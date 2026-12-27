/* Function similarity (BSim-style structural + mnemonic MinHash sketch)    */

#define SIM_MAX_RESULTS 64
#define SIM_MAX_SCAN_FUNCS 2048
#define SIM_CFG_BYTE_BUDGET (16ull * 1024 * 1024)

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
    if (!arch_is_x86()) {
        uint8_t oc = 0;
        uint8_t types[8];
        uint8_t shapes[8];
        memset(types, 0, sizeof types);
        memset(shapes, 0, sizeof shapes);
        if (G.arch == REX_ARCH_ARM) {
            const cs_arm *a = &ci->detail->arm;
            oc = a->op_count > 8 ? 8 : a->op_count;
            for (uint8_t i = 0; i < oc; ++i) {
                types[i] = (uint8_t)a->operands[i].type;
                if (a->operands[i].type == ARM_OP_MEM)
                    shapes[i] = (uint8_t)((a->operands[i].mem.index != ARM_REG_INVALID)
                                          | (a->operands[i].subtracted ? 2 : 0));
            }
        } else if (G.arch == REX_ARCH_AARCH64) {
            const cs_arm64 *a = &ci->detail->arm64;
            oc = a->op_count > 8 ? 8 : a->op_count;
            for (uint8_t i = 0; i < oc; ++i) {
                types[i] = (uint8_t)a->operands[i].type;
                if (a->operands[i].type == ARM64_OP_MEM)
                    shapes[i] = (uint8_t)(a->operands[i].mem.index != ARM64_REG_INVALID);
            }
        }
        h = (h ^ oc) * 16777619u;
        for (uint8_t i = 0; i < oc; ++i) {
            h = (h ^ ((uint32_t)types[i] * 0x9e3779b9u + shapes[i])) * 16777619u;
        }
        return sim_mix32(h);
    }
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

static void sim_fp_from_cfg(const CFG *cfg, SimFp *fp, uint64_t *bytes_out)
{
    sim_fp_init(fp);
    if (!cfg)
        return;
    fp->blocks = (uint32_t)cfg->nblocks;
    fp->insns = (uint32_t)cfg->ninsns;
    fp->calls = (uint32_t)cfg->ncalls;
    for (size_t bi = 0; bi < cfg->nblocks; ++bi) {
        const RBlock *b = &cfg->blocks[bi];
        fp->edges += b->succ_count;
        for (uint8_t e = 0; e < b->succ_count; ++e) {
            if (b->succ_kind[e] == 2) fp->cond_edges++;
            if (b->succ_va[e] && b->succ_va[e] <= b->start) fp->loops++;
        }
    }
    uint32_t prev = 0;
    int have_prev = 0;
    for (size_t i = 0; i < cfg->ninsns; ++i) {
        const RInsn *ri = &cfg->insns[i];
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
    if (bytes_out) *bytes_out = cfg->bytes_decoded;
}

static int sim_build_fp(const RexFunc *f, SimFp *fp, uint64_t *bytes_out)
{
    CFG cfg;
    if (!f || f->addr == 0 || !cfg_parse(f->addr, f->end, &cfg))
        return 0;
    sim_fp_from_cfg(&cfg, fp, bytes_out);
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

#define BSIM_DB_MAX (512ull * 1024 * 1024)

typedef struct {
    char magic[8];
    uint32_t version;
    uint32_t header_size;
    uint64_t path_hash;
    uint64_t src_size;
    uint64_t nfuncs;
    uint64_t name_bytes;
    uint64_t recs_off;
    uint64_t names_off;
    uint64_t file_size;
    char image[256];
} BsimDbHdr;

static uint64_t bsim_align8(uint64_t v) { return (v + 7ull) & ~7ull; }

static int bsim_write_db(const char *out_path, uint64_t limit)
{
    if (!out_path || !*out_path)
        return AN_ERR_ARGS;
    ensure_functions_expanded();
    if (!G.funcs || !G.nfuncs)
        return AN_ERR_NOT_FOUND;
    if (limit == 0 || limit > 65536)
        limit = 4096;
    SimFpRec *recs = NULL;
    size_t nrecs = 0, caprecs = 0;
    Buf names = {0};
    int truncated = 0;
    for (size_t i = 0; i < G.nfuncs; ++i) {
        const RexFunc *f = &G.funcs[i];
        if (!f->addr || f->addr == 0)
            continue;
        if (nrecs >= limit) { truncated = 1; break; }
        SimFp fp;
        uint64_t used = 0;
        if (!sim_build_fp(f, &fp, &used) || !used)
            continue;
        if (nrecs == caprecs) {
            size_t nc = caprecs ? caprecs * 2 : 256;
            if (nc > 65536) nc = 65536;
            SimFpRec *nr = realloc(recs, nc * sizeof *nr);
            if (!nr) { free(recs); free(names.data); return AN_ERR_OOM; }
            recs = nr;
            caprecs = nc;
        }
        char synth[40];
        const uint8_t *nm = f->name;
        size_t nl = f->name_len;
        if (!nm || !nl) {
            int k = snprintf(synth, sizeof synth, "sub_%llx",
                             (unsigned long long)f->addr);
            nm = (const uint8_t *)synth;
            nl = (size_t)k;
        }
        if (names.len + nl > (64ull << 20)) { truncated = 1; break; }
        SimFpRec *r = &recs[nrecs++];
        memset(r, 0, sizeof *r);
        r->source_va = f->addr;
        r->name_off = (uint32_t)names.len;
        r->name_len = (uint32_t)nl;
        r->fp = fp;
        buf_put(&names, nm, nl);
    }
    if (!recs || !nrecs) {
        free(recs);
        free(names.data);
        return AN_ERR_NOT_FOUND;
    }
    BsimDbHdr hdr;
    memset(&hdr, 0, sizeof hdr);
    memcpy(hdr.magic, "REXBSIM1", 8);
    hdr.version = 1;
    hdr.header_size = (uint32_t)sizeof hdr;
    hdr.path_hash = graph_path_hash((const uint8_t *)G.path, G.path_len);
    hdr.src_size = G.size;
    hdr.nfuncs = nrecs;
    hdr.name_bytes = names.len;
    hdr.recs_off = bsim_align8(sizeof hdr);
    hdr.names_off = bsim_align8(hdr.recs_off + (uint64_t)nrecs * sizeof(SimFpRec));
    hdr.file_size = hdr.names_off + names.len;
    const char *base = strrchr((const char *)G.path, '/');
    base = base ? base + 1 : (const char *)G.path;
    snprintf(hdr.image, sizeof hdr.image, "%s", base);
    char tmp[4096];
    snprintf(tmp, sizeof tmp, "%s.tmp.%d", out_path, (int)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) { free(recs); free(names.data); return AN_ERR_IO; }
    int ok = graph_write_all(fd, &hdr, sizeof hdr);
    uint64_t cur = sizeof hdr;
    static const uint8_t zeros[4096];
    while (ok && cur < hdr.recs_off) {
        uint64_t n = hdr.recs_off - cur;
        if (n > sizeof zeros) n = sizeof zeros;
        ok = graph_write_all(fd, zeros, (size_t)n);
        cur += n;
    }
    if (ok) { ok = graph_write_all(fd, recs, (size_t)hdr.nfuncs * sizeof(SimFpRec)); cur += hdr.nfuncs * sizeof(SimFpRec); }
    while (ok && cur < hdr.names_off) {
        uint64_t n = hdr.names_off - cur;
        if (n > sizeof zeros) n = sizeof zeros;
        ok = graph_write_all(fd, zeros, (size_t)n);
        cur += n;
    }
    if (ok && names.len)
        ok = graph_write_all(fd, names.data, names.len);
    if (close(fd) != 0)
        ok = 0;
    free(recs);
    free(names.data);
    if (!ok || rename(tmp, out_path) != 0) {
        unlink(tmp);
        return AN_ERR_IO;
    }
    return AN_OK;
}

static int emit_bsim_build_query(Buf *out, uint64_t limit,
                                  const uint8_t *out_path, size_t out_len)
{
    char db[4096];
    if (!out_path || out_len == 0 || out_len >= sizeof db)
        return AN_ERR_ARGS;
    memcpy(db, out_path, out_len);
    db[out_len] = 0;
    int rc = bsim_write_db(db, limit);
    if (rc != AN_OK)
        return rc;
    buf_lit(out, "{\"schema_version\":1,\"mode\":\"build\",\"format\":\"REXBSIM1\",\"database\":");
    buf_json_str(out, (const uint8_t *)db, strlen(db));
    buf_lit(out, ",\"image\":");
    const char *base = strrchr((const char *)G.path, '/');
    base = base ? base + 1 : (const char *)G.path;
    buf_json_str(out, (const uint8_t *)base, strlen(base));
    buf_lit(out, ",\"functions\":");
    ensure_functions_expanded();
    uint64_t count = 0;
    /* Re-open header count: reading database header is cheap. */
    int fd = open(db, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        BsimDbHdr h;
        if (read(fd, &h, sizeof h) == (ssize_t)sizeof h
            && memcmp(h.magic, "REXBSIM1", 8) == 0)
            count = h.nfuncs;
        close(fd);
    }
    buf_dec(out, count);
    buf_lit(out, ",\"truncated\":false}");
    return AN_OK;
}

typedef struct {
    int score;
    SimFpRec rec;
    char name[256];
    char image[256];
} SimDbMatch;

static void sim_db_insert(SimDbMatch *best, size_t *n, size_t cap,
                          const SimDbMatch *m)
{
    if (*n < cap) {
        size_t i = (*n)++;
        while (i > 0 && (best[i - 1].score < m->score
               || (best[i - 1].score == m->score
                   && strcmp(best[i - 1].name, m->name) > 0))) {
            best[i] = best[i - 1];
            i--;
        }
        best[i] = *m;
        return;
    }
    if (m->score < best[cap - 1].score
        || (m->score == best[cap - 1].score
            && strcmp(m->name, best[cap - 1].name) >= 0))
        return;
    size_t i = cap - 1;
    while (i > 0 && (best[i - 1].score < m->score
           || (best[i - 1].score == m->score
               && strcmp(best[i - 1].name, m->name) > 0))) {
        best[i] = best[i - 1];
        i--;
    }
    best[i] = *m;
}

static int emit_similar_db_query(Buf *out, uint64_t va, uint64_t limit,
                                 uint64_t min_percent, const uint8_t *db,
                                 size_t db_len)
{
    char db_path[4096];
    if (!db || !db_len || db_len >= sizeof db_path)
        return AN_ERR_ARGS;
    if (limit == 0 || limit > SIM_MAX_RESULTS)
        limit = 16;
    if (min_percent > 100)
        return AN_ERR_ARGS;
    memcpy(db_path, db, db_len);
    db_path[db_len] = 0;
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
    SimDbMatch best[SIM_MAX_RESULTS];
    size_t nbest = 0;
    uint64_t scanned = 0;
    char image[256] = "";
    int db_is_graph = 0;
    RefGraphView gv;
    memset(&gv, 0, sizeof gv);
    if (graph_view_open_path(db_path, &gv)) {
        db_is_graph = 1;
        uint64_t nf = gv.hdr->nfp;
        if (nf > 65536) nf = 65536;
        const char *base = strrchr(db_path, '/');
        base = base ? base + 1 : db_path;
        snprintf(image, sizeof image, "%s", base);
        for (uint64_t i = 0; i < nf; ++i) {
            const SimFpRec *r = graph_view_fp_at(&gv, i);
            if (!r) continue;
            scanned++;
            int score = sim_score(&tfp, &r->fp);
            if (score < threshold)
                continue;
            SimDbMatch m;
            memset(&m, 0, sizeof m);
            m.score = score;
            m.rec = *r;
            snprintf(m.image, sizeof m.image, "%s", image);
            size_t nl = r->name_len < sizeof m.name - 1 ? r->name_len : sizeof m.name - 1;
            if (nl && graph_view_name_copy(&gv, r->name_off, nl, m.name, sizeof m.name - 1))
                m.name[nl] = 0;
            else
                snprintf(m.name, sizeof m.name, "sub_%llx",
                         (unsigned long long)r->source_va);
            sim_db_insert(best, &nbest, (size_t)limit, &m);
        }
        graph_view_close(&gv);
    } else {
        int fd = open(db_path, O_RDONLY | O_CLOEXEC);
        if (fd < 0)
            return AN_ERR_IO;
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)
            || st.st_size < (off_t)sizeof(BsimDbHdr)
            || (uint64_t)st.st_size > BSIM_DB_MAX) {
            close(fd);
            return AN_ERR_IO;
        }
        size_t fsz = (size_t)st.st_size;
        uint8_t *buf = malloc(fsz);
        if (!buf) { close(fd); return AN_ERR_OOM; }
        size_t got = 0;
        while (got < fsz) {
            ssize_t n = read(fd, buf + got, fsz - got);
            if (n <= 0) break;
            got += (size_t)n;
        }
        close(fd);
        const BsimDbHdr *h = (const BsimDbHdr *)buf;
        int ok = got == fsz && fsz >= sizeof *h
            && memcmp(h->magic, "REXBSIM1", 8) == 0
            && h->version == 1 && h->header_size == sizeof *h
            && h->nfuncs <= 1000000 && h->name_bytes <= (64ull << 20)
            && h->recs_off >= sizeof *h
            && h->recs_off + h->nfuncs * sizeof(SimFpRec) <= fsz
            && h->names_off <= fsz
            && h->name_bytes <= fsz - h->names_off
            && h->file_size <= fsz;
        if (!ok) { free(buf); return AN_ERR_IO; }
        snprintf(image, sizeof image, "%s", h->image);
        const SimFpRec *recs = (const SimFpRec *)(buf + h->recs_off);
        const uint8_t *names = buf + h->names_off;
        for (uint64_t i = 0; i < h->nfuncs; ++i) {
            const SimFpRec *r = &recs[i];
            if (r->name_off > h->name_bytes
                || r->name_len > h->name_bytes - r->name_off)
                continue;
            scanned++;
            int score = sim_score(&tfp, &r->fp);
            if (score < threshold)
                continue;
            SimDbMatch m;
            memset(&m, 0, sizeof m);
            m.score = score;
            m.rec = *r;
            snprintf(m.image, sizeof m.image, "%s", image);
            size_t nl = r->name_len < sizeof m.name - 1 ? r->name_len : sizeof m.name - 1;
            memcpy(m.name, names + r->name_off, nl);
            m.name[nl] = 0;
            sim_db_insert(best, &nbest, (size_t)limit, &m);
        }
        free(buf);
    }
    buf_lit(out, "{\"schema_version\":1,\"mode\":\"db\",\"target\":{\"addr\":");
    buf_hex_str(out, target.addr);
    buf_lit(out, ",\"name\":");
    emit_func_name(out, &target);
    buf_lit(out, ",\"blocks\":");
    buf_dec(out, tfp.blocks);
    buf_lit(out, ",\"instructions\":");
    buf_dec(out, tfp.insns);
    buf_lit(out, "},\"database\":");
    buf_json_str(out, (const uint8_t *)db_path, strlen(db_path));
    buf_lit(out, ",\"image\":");
    buf_json_str(out, (const uint8_t *)image, strlen(image));
    buf_lit(out, ",\"items\":[");
    for (size_t i = 0; i < nbest; ++i) {
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int f = 1;
        buf_dec_field(out, "rank", (uint64_t)i + 1, &f);
        buf_key(out, "image", &f);
        buf_json_cstr(out, best[i].image, strlen(best[i].image));
        buf_hex_field(out, "source_addr", best[i].rec.source_va, &f);
        buf_key(out, "name", &f);
        buf_json_cstr(out, best[i].name, strlen(best[i].name));
        buf_dec_field(out, "score", (uint64_t)best[i].score, &f);
        buf_dec_field(out, "blocks", best[i].rec.fp.blocks, &f);
        buf_dec_field(out, "instructions", best[i].rec.fp.insns, &f);
        buf_dec_field(out, "calls", best[i].rec.fp.calls, &f);
        buf_dec_field(out, "edges", best[i].rec.fp.edges, &f);
        buf_ch(out, '}');
    }
    buf_lit(out, "],\"scanned_functions\":");
    buf_dec(out, scanned);
    buf_lit(out, ",\"stop_reason\":\"complete\",\"truncated\":false}");
    (void)db_is_graph;
    return AN_OK;
}

static int emit_similar_query(Buf *out, uint64_t va, uint64_t limit,
                              uint64_t min_percent, const uint8_t *db,
                              size_t db_len)
{
    if (db && db_len)
        return emit_similar_db_query(out, va, limit, min_percent, db, db_len);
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
