/* Bytecode static analysis for JVM class files, DEX and WebAssembly.
   Bounded decode, CFG recovery, references and heuristic pseudocode. */

#define BC_MAX_INSNS 8192u
#define BC_MAX_SWITCH 4096u
#define BC_MAX_HANDLERS 128u
#define BC_MAX_BLOCKS 1024u

enum {
    BC_FMT_NONE = 0,
    BC_FMT_JVM = 1,
    BC_FMT_DEX = 2,
    BC_FMT_WASM = 3,
    BC_FMT_CLR = 4,
};

enum {
    BC_FLOW_NORMAL = 0,
    BC_FLOW_COND = 1,
    BC_FLOW_GOTO = 2,
    BC_FLOW_SWITCH = 3,
    BC_FLOW_RETURN = 4,
    BC_FLOW_THROW = 5,
    BC_FLOW_CALL = 6,
    BC_FLOW_STOP = 7,
};

#define BC_IFLAG_WIDE 1u
#define BC_IFLAG_DATA 2u
#define BC_IFLAG_EXIT 4u

#define BC_TGT_EXIT (-2)

typedef struct {
    int64_t key;
    int32_t target;
} BcSwitchEnt;

typedef struct {
    uint32_t off;
    uint32_t size;
    uint32_t op;
    uint32_t a, b, c;
    int64_t imm;
    int32_t target;
    uint32_t sw_off;
    uint16_t sw_n;
    uint8_t flow;
    uint8_t flags;
} BcInsn;

typedef struct {
    uint32_t start, end, handler;
    int32_t type;
    uint32_t catch_token;
    uint8_t catch_all;
} BcHandler;

typedef struct {
    const uint8_t *code;
    size_t code_len;
    BcInsn *ins;
    size_t nins, capins;
    BcSwitchEnt *sw;
    size_t nsw, capsw;
    BcHandler *handlers;
    size_t nh;
    int truncated;
    int decode_errors;
    int unsupported;
    const char *stop_reason;
    uint32_t max_stack;
    uint32_t max_locals;
    const ClrMeta *clr;
} BcCode;

typedef struct {
    uint32_t start, end;
} BcBlock;

typedef struct {
    BcBlock *blocks;
    size_t nblocks;
    int32_t *insn_block;
    uint8_t *labeled;
    size_t invalid_targets;
    int truncated;
} BcCfg;

typedef struct {
    Buf *out;
    int first;
    uint64_t emitted;
    uint64_t limit;
    int truncated;
} BcLineWriter;

typedef struct {
    BcCode *bc;
    BcCfg *cfg;
} BcPseudoArgs;

static void bc_code_free(BcCode *bc)
{
    if (!bc) return;
    free(bc->ins);
    free(bc->sw);
    free(bc->handlers);
    memset(bc, 0, sizeof *bc);
}

static BcInsn *bc_add_insn(BcCode *bc)
{
    if (bc->nins >= BC_MAX_INSNS) {
        bc->truncated = 1;
        if (!bc->stop_reason) bc->stop_reason = "instruction_limit";
        return NULL;
    }
    if (bc->nins == bc->capins) {
        size_t nc = bc->capins ? bc->capins * 2 : 64;
        if (nc > BC_MAX_INSNS) nc = BC_MAX_INSNS;
        BcInsn *ni = realloc(bc->ins, nc * sizeof *ni);
        if (!ni) {
            bc->stop_reason = "allocation_failed";
            return NULL;
        }
        bc->ins = ni;
        bc->capins = nc;
    }
    BcInsn *in = &bc->ins[bc->nins++];
    memset(in, 0, sizeof *in);
    in->target = -1;
    return in;
}

static int bc_add_switch(BcCode *bc, int64_t key, int32_t target)
{
    if (bc->nsw >= BC_MAX_SWITCH) {
        bc->truncated = 1;
        if (!bc->stop_reason) bc->stop_reason = "switch_limit";
        return 0;
    }
    if (bc->nsw == bc->capsw) {
        size_t nc = bc->capsw ? bc->capsw * 2 : 32;
        if (nc > BC_MAX_SWITCH) nc = BC_MAX_SWITCH;
        BcSwitchEnt *ns = realloc(bc->sw, nc * sizeof *ns);
        if (!ns) {
            bc->stop_reason = "allocation_failed";
            return 0;
        }
        bc->sw = ns;
        bc->capsw = nc;
    }
    bc->sw[bc->nsw].key = key;
    bc->sw[bc->nsw].target = target;
    bc->nsw++;
    return 1;
}

static int bc_add_handler(BcCode *bc, uint32_t start, uint32_t end,
                          uint32_t handler, int32_t type, int catch_all)
{
    if (bc->nh >= BC_MAX_HANDLERS) {
        bc->truncated = 1;
        return 0;
    }
    if (!bc->handlers) {
        bc->handlers = calloc(BC_MAX_HANDLERS, sizeof *bc->handlers);
        if (!bc->handlers) {
            bc->stop_reason = "allocation_failed";
            return 0;
        }
    }
    BcHandler *h = &bc->handlers[bc->nh++];
    h->start = start;
    h->end = end;
    h->handler = handler;
    h->type = type;
    h->catch_token = 0;
    h->catch_all = (uint8_t)(catch_all != 0);
    return 1;
}

static int bc_find_insn_off(const BcCode *bc, int64_t off)
{
    if (off < 0 || bc->nins == 0)
        return -1;
    size_t lo = 0, hi = bc->nins;
    uint64_t u = (uint64_t)off;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (bc->ins[mid].off < u) lo = mid + 1;
        else hi = mid;
    }
    if (lo < bc->nins && bc->ins[lo].off == u)
        return (int)lo;
    return -1;
}

static void bc_cfg_free(BcCfg *cfg)
{
    if (!cfg) return;
    free(cfg->blocks);
    free(cfg->insn_block);
    free(cfg->labeled);
    memset(cfg, 0, sizeof *cfg);
}

static void bc_mark_target(const BcCode *bc, int32_t off, uint8_t *leader,
                           size_t *invalid)
{
    if (off == BC_TGT_EXIT)
        return;
    if (off < 0) {
        if (off != -1) (*invalid)++;
        return;
    }
    int idx = bc_find_insn_off(bc, off);
    if (idx >= 0) leader[idx] = 1;
    else (*invalid)++;
}

static int bc_cfg_build(const BcCode *bc, BcCfg *cfg)
{
    memset(cfg, 0, sizeof *cfg);
    if (bc->nins == 0)
        return 1;
    uint8_t *leader = calloc(bc->nins, 1);
    if (!leader)
        return 0;
    leader[0] = 1;
    for (size_t i = 0; i < bc->nins; ++i) {
        const BcInsn *in = &bc->ins[i];
        if (in->flow == BC_FLOW_COND || in->flow == BC_FLOW_GOTO
            || in->flow == BC_FLOW_CALL) {
            if (in->target == -1) cfg->invalid_targets++;
            else bc_mark_target(bc, in->target, leader, &cfg->invalid_targets);
        } else if (in->flow == BC_FLOW_SWITCH) {
            if (in->target == -1) cfg->invalid_targets++;
            else bc_mark_target(bc, in->target, leader, &cfg->invalid_targets);
            for (uint16_t k = 0; k < in->sw_n; ++k) {
                uint32_t si = in->sw_off + k;
                if (si < bc->nsw)
                    bc_mark_target(bc, bc->sw[si].target, leader, &cfg->invalid_targets);
            }
        }
        if (in->flow != BC_FLOW_NORMAL && i + 1 < bc->nins)
            leader[i + 1] = 1;
    }
    for (size_t h = 0; h < bc->nh; ++h)
        bc_mark_target(bc, (int32_t)bc->handlers[h].handler, leader,
                       &cfg->invalid_targets);
    cfg->insn_block = calloc(bc->nins, sizeof *cfg->insn_block);
    cfg->blocks = calloc(BC_MAX_BLOCKS, sizeof *cfg->blocks);
    if (!cfg->insn_block || !cfg->blocks) {
        free(leader);
        bc_cfg_free(cfg);
        return 0;
    }
    size_t i = 0;
    while (i < bc->nins) {
        size_t start = i;
        size_t j = i + 1;
        while (j < bc->nins && !leader[j]) j++;
        if (cfg->nblocks >= BC_MAX_BLOCKS) {
            cfg->truncated = 1;
            break;
        }
        int32_t bi = (int32_t)cfg->nblocks;
        cfg->blocks[cfg->nblocks].start = (uint32_t)start;
        cfg->blocks[cfg->nblocks].end = (uint32_t)(j - 1);
        for (size_t k = start; k < j; ++k)
            cfg->insn_block[k] = bi;
        cfg->nblocks++;
        i = j;
    }
    cfg->labeled = calloc(cfg->nblocks ? cfg->nblocks : 1, 1);
    if (!cfg->labeled) {
        free(leader);
        bc_cfg_free(cfg);
        return 0;
    }
    for (size_t bi = 0; bi < cfg->nblocks; ++bi) {
        const BcInsn *li = &bc->ins[cfg->blocks[bi].end];
        if (li->flow == BC_FLOW_COND || li->flow == BC_FLOW_GOTO
            || li->flow == BC_FLOW_CALL) {
            int idx = bc_find_insn_off(bc, li->target);
            if (idx >= 0) cfg->labeled[cfg->insn_block[idx]] = 1;
        } else if (li->flow == BC_FLOW_SWITCH) {
            int idx = bc_find_insn_off(bc, li->target);
            if (idx >= 0) cfg->labeled[cfg->insn_block[idx]] = 1;
            for (uint16_t k = 0; k < li->sw_n; ++k) {
                uint32_t si = li->sw_off + k;
                if (si >= bc->nsw) break;
                idx = bc_find_insn_off(bc, bc->sw[si].target);
                if (idx >= 0) cfg->labeled[cfg->insn_block[idx]] = 1;
            }
        }
    }
    for (size_t h = 0; h < bc->nh; ++h) {
        int idx = bc_find_insn_off(bc, bc->handlers[h].handler);
        if (idx >= 0) cfg->labeled[cfg->insn_block[idx]] = 1;
    }
    free(leader);
    return 1;
}

static void bc_append_label(Buf *b, int32_t off)
{
    static const char hx[] = "0123456789abcdef";
    if (off < 0) { buf_lit(b, "L?"); return; }
    buf_ch(b, 'L');
    uint32_t v = (uint32_t)off;
    unsigned top = v ? (31u - (unsigned)__builtin_clz(v)) >> 2 : 0;
    for (unsigned k = top + 1; k-- > 0;)
        buf_ch(b, hx[(v >> (k * 4)) & 15]);
}

static void bc_put_quoted(Buf *o, const uint8_t *p, size_t n)
{
    static const char hx[] = "0123456789abcdef";
    buf_ch(o, '"');
    for (size_t i = 0; i < n && i < 256; ++i) {
        uint8_t c = p[i];
        if (c == '"' || c == '\\') { buf_ch(o, '\\'); buf_ch(o, (char)c); }
        else if (c == '\n') buf_lit(o, "\\n");
        else if (c == '\r') buf_lit(o, "\\r");
        else if (c == '\t') buf_lit(o, "\\t");
        else if (c >= 32 && c < 127) buf_ch(o, (char)c);
        else {
            buf_lit(o, "\\x");
            buf_ch(o, hx[c >> 4]);
            buf_ch(o, hx[c & 15]);
        }
    }
    if (n > 256) buf_lit(o, "...");
    buf_ch(o, '"');
}

static void bc_lw_init(BcLineWriter *lw, Buf *out, uint64_t limit)
{
    memset(lw, 0, sizeof *lw);
    lw->out = out;
    lw->first = 1;
    lw->limit = limit;
}

static int bc_lw_line(BcLineWriter *lw, uint32_t off, const uint8_t *text, size_t len)
{
    if (lw->emitted >= lw->limit) {
        lw->truncated = 1;
        return 0;
    }
    if (!lw->first) buf_ch(lw->out, ',');
    lw->first = 0;
    buf_ch(lw->out, '{');
    int f = 1;
    buf_hex_field(lw->out, "offset", off, &f);
    buf_key(lw->out, "text", &f);
    buf_json_str(lw->out, text, len);
    buf_ch(lw->out, '}');
    lw->emitted++;
    return 1;
}

static int bc_lw_lit(BcLineWriter *lw, uint32_t off, const char *text)
{
    return bc_lw_line(lw, off, (const uint8_t *)text, strlen(text));
}

static const char *bc_flow_name(uint8_t flow)
{
    switch (flow) {
    case BC_FLOW_COND: return "cond";
    case BC_FLOW_GOTO: return "goto";
    case BC_FLOW_SWITCH: return "switch";
    case BC_FLOW_RETURN: return "return";
    case BC_FLOW_THROW: return "throw";
    case BC_FLOW_CALL: return "call";
    case BC_FLOW_STOP: return "stop";
    default: return "normal";
    }
}

typedef void (*BcFmtFn)(void *ctx, const BcCode *bc, const BcInsn *in,
                        Buf *mn, Buf *ops);

static int bc_emit_insn_page(Buf *out, int *f, const BcCode *bc,
                             uint64_t cursor, uint64_t limit,
                             BcFmtFn fmt, void *ctx)
{
    size_t start = cursor > bc->nins ? bc->nins : (size_t)cursor;
    size_t end = start + limit;
    if (end > bc->nins) end = bc->nins;
    buf_dec_field(out, "instructions_total", bc->nins, f);
    buf_dec_field(out, "instructions_offset", cursor, f);
    buf_dec_field(out, "instructions_emitted", end - start, f);
    buf_bool_field(out, "instructions_truncated", end < bc->nins, f);
    if (end < bc->nins)
        buf_dec_field(out, "next_cursor", end, f);
    buf_key(out, "instructions", f);
    buf_ch(out, '[');
    Buf mn = {0}, ops = {0};
    for (size_t i = start; i < end; ++i) {
        const BcInsn *in = &bc->ins[i];
        if (i > start) buf_ch(out, ',');
        buf_reset(&mn); buf_reset(&ops);
        fmt(ctx, bc, in, &mn, &ops);
        buf_ch(out, '{');
        int xf = 1;
        buf_dec_field(out, "index", i, &xf);
        buf_hex_field(out, "offset", in->off, &xf);
        buf_dec_field(out, "size", in->size, &xf);
        buf_key(out, "bytes", &xf);
        buf_ch(out, '"');
        {
            static const char hx[] = "0123456789abcdef";
            size_t blen = in->size < 64 ? in->size : 64;
            if (in->off + blen <= bc->code_len) {
                for (size_t k = 0; k < blen; ++k) {
                    uint8_t b = bc->code[in->off + k];
                    buf_ch(out, hx[b >> 4]);
                    buf_ch(out, hx[b & 15]);
                }
            }
            if (in->size > 64) buf_lit(out, "...");
        }
        buf_ch(out, '"');
        buf_key(out, "mnemonic", &xf);
        buf_json_str(out, mn.data ? mn.data : (const uint8_t *)"", mn.len);
        buf_key(out, "operands", &xf);
        buf_json_str(out, ops.data ? ops.data : (const uint8_t *)"", ops.len);
        if (in->flow != BC_FLOW_NORMAL) {
            buf_key(out, "flow", &xf);
            const char *fn = bc_flow_name(in->flow);
            buf_json_cstr(out, fn, strlen(fn));
        }
        if (in->target >= 0) buf_hex_field(out, "target", (uint64_t)in->target, &xf);
        if (in->target == BC_TGT_EXIT) buf_bool_field(out, "exit", 1, &xf);
        if (in->flow == BC_FLOW_SWITCH) buf_dec_field(out, "switch_cases", in->sw_n, &xf);
        if (in->flags & BC_IFLAG_WIDE) buf_bool_field(out, "wide", 1, &xf);
        if (in->flags & BC_IFLAG_DATA) buf_bool_field(out, "synthetic", 1, &xf);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    free(mn.data); free(ops.data);
    return AN_OK;
}

static void bc_emit_edge(Buf *out, const BcCode *bc, const BcCfg *cfg,
                         const char *kind, int32_t target, int has_key, int64_t key)
{
    buf_ch(out, '{');
    int ef = 1;
    buf_key(out, "kind", &ef);
    buf_json_cstr(out, kind, strlen(kind));
    if (has_key) buf_i64_field(out, "case", key, &ef);
    if (target == BC_TGT_EXIT) {
        buf_bool_field(out, "exit", 1, &ef);
    } else if (target >= 0) {
        int idx = bc_find_insn_off(bc, target);
        if (idx >= 0 && idx < (int)bc->nins) {
            buf_hex_field(out, "target", (uint64_t)bc->ins[idx].off, &ef);
            buf_dec_field(out, "block", cfg->insn_block[idx], &ef);
        } else {
            buf_bool_field(out, "invalid", 1, &ef);
            buf_hex_field(out, "target", (uint64_t)target, &ef);
        }
    } else {
        buf_bool_field(out, "invalid", 1, &ef);
    }
    buf_ch(out, '}');
}

static void bc_emit_blocks(Buf *out, int *f, const BcCode *bc, const BcCfg *cfg)
{
    buf_dec_field(out, "blocks_total", cfg->nblocks, f);
    buf_bool_field(out, "blocks_truncated", cfg->truncated, f);
    if (cfg->invalid_targets)
        buf_dec_field(out, "invalid_edges", cfg->invalid_targets, f);
    buf_key(out, "blocks", f);
    buf_ch(out, '[');
    for (size_t bi = 0; bi < cfg->nblocks; ++bi) {
        const BcBlock *blk = &cfg->blocks[bi];
        if (bi) buf_ch(out, ',');
        buf_ch(out, '{');
        int bf = 1;
        const BcInsn *first = &bc->ins[blk->start];
        const BcInsn *last = &bc->ins[blk->end];
        buf_dec_field(out, "index", bi, &bf);
        buf_dec_field(out, "start_index", blk->start, &bf);
        buf_dec_field(out, "end_index", blk->end, &bf);
        buf_dec_field(out, "instructions", blk->end - blk->start + 1, &bf);
        buf_hex_field(out, "start", first->off, &bf);
        buf_hex_field(out, "end", (uint64_t)last->off + last->size, &bf);
        buf_key(out, "successors", &bf);
        buf_ch(out, '[');
        int sf = 1;
        int32_t fall = -1;
        if (blk->end + 1 < bc->nins)
            fall = (int32_t)bc->ins[blk->end + 1].off;
        switch (last->flow) {
        case BC_FLOW_NORMAL:
            if (fall >= 0) {
                if (!sf) buf_ch(out, ',');
                sf = 0;
                bc_emit_edge(out, bc, cfg, "fallthrough", fall, 0, 0);
            } else {
                if (!sf) buf_ch(out, ',');
                sf = 0;
                bc_emit_edge(out, bc, cfg, "fallthrough", BC_TGT_EXIT, 0, 0);
            }
            break;
        case BC_FLOW_COND:
            if (!sf) buf_ch(out, ',');
            sf = 0;
            bc_emit_edge(out, bc, cfg, "branch", last->target, 0, 0);
            if (fall >= 0) {
                buf_ch(out, ',');
                bc_emit_edge(out, bc, cfg, "fallthrough", fall, 0, 0);
            } else {
                buf_ch(out, ',');
                bc_emit_edge(out, bc, cfg, "fallthrough", BC_TGT_EXIT, 0, 0);
            }
            break;
        case BC_FLOW_GOTO:
            if (!sf) buf_ch(out, ',');
            sf = 0;
            bc_emit_edge(out, bc, cfg, "jump", last->target, 0, 0);
            break;
        case BC_FLOW_CALL:
            if (!sf) buf_ch(out, ',');
            sf = 0;
            bc_emit_edge(out, bc, cfg, "call", last->target, 0, 0);
            if (fall >= 0) {
                buf_ch(out, ',');
                bc_emit_edge(out, bc, cfg, "fallthrough", fall, 0, 0);
            }
            break;
        case BC_FLOW_SWITCH:
            if (!sf) buf_ch(out, ',');
            sf = 0;
            bc_emit_edge(out, bc, cfg, "default", last->target, 0, 0);
            for (uint16_t k = 0; k < last->sw_n; ++k) {
                uint32_t si = last->sw_off + k;
                if (si >= bc->nsw) break;
                buf_ch(out, ',');
                bc_emit_edge(out, bc, cfg, "case", bc->sw[si].target, 1, bc->sw[si].key);
            }
            break;
        default:
            break;
        }
        /* exception handler edges for blocks overlapping a try range */
        int seen_targets[16];
        size_t nseen = 0;
        uint64_t b0 = first->off;
        uint64_t b1 = (uint64_t)last->off + last->size;
        for (size_t h = 0; h < bc->nh && nseen < 16; ++h) {
            const BcHandler *hd = &bc->handlers[h];
            if (b0 >= hd->end || b1 <= hd->start)
                continue;
            int idx = bc_find_insn_off(bc, (int32_t)hd->handler);
            if (idx < 0) continue;
            int dup = 0;
            for (size_t s = 0; s < nseen; ++s)
                if (seen_targets[s] == hd->handler) { dup = 1; break; }
            if (dup) continue;
            seen_targets[nseen++] = (int32_t)hd->handler;
            if (!sf) buf_ch(out, ',');
            sf = 0;
            bc_emit_edge(out, bc, cfg, "handler", (int32_t)hd->handler, 0, 0);
        }
        (void)sf;
        buf_ch(out, ']');
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
}

static void bc_emit_handlers(Buf *out, int *f, const BcCode *bc)
{
    if (!bc->nh)
        return;
    buf_key(out, "handlers", f);
    buf_ch(out, '[');
    for (size_t i = 0; i < bc->nh; ++i) {
        const BcHandler *h = &bc->handlers[i];
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int hf = 1;
        buf_hex_field(out, "start", h->start, &hf);
        buf_hex_field(out, "end", h->end, &hf);
        buf_hex_field(out, "handler", h->handler, &hf);
        if (h->catch_token) {
            char ct[16];
            snprintf(ct, sizeof ct, "0x%08x", h->catch_token);
            buf_key(out, "catch_type_token", &hf);
            buf_json_cstr(out, ct, strlen(ct));
        }
        if (h->catch_all) buf_bool_field(out, "catch_all", 1, &hf);
        else if (h->type >= 0) buf_dec_field(out, "type_index", (uint64_t)h->type, &hf);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
}

typedef void (*BcPseudoFn)(void *ctx, const BcCode *bc, const BcCfg *cfg,
                           BcLineWriter *lw);

static void bc_emit_pseudocode(Buf *out, int *f, const BcCode *bc,
                               const BcCfg *cfg, uint64_t line_limit,
                               BcPseudoFn pseudo, void *ctx)
{
    if (line_limit == 0) line_limit = 512;
    if (line_limit > 4096) line_limit = 4096;
    buf_key(out, "lines", f);
    buf_ch(out, '[');
    BcLineWriter lw;
    bc_lw_init(&lw, out, line_limit);
    if (pseudo)
        pseudo(ctx, bc, cfg, &lw);
    buf_ch(out, ']');
    buf_dec_field(out, "lines_emitted", lw.emitted, f);
    buf_bool_field(out, "lines_truncated", lw.truncated, f);
}

static int bc_detect_format(const uint8_t *map, size_t sz, int *fmt)
{
    if (sz >= 24 && map[0] == 0xca && map[1] == 0xfe && map[2] == 0xba
        && map[3] == 0xbe) {
        uint16_t major = fmt_rd16be(map + 6);
        if (major >= 45 && major <= 100) { *fmt = BC_FMT_JVM; return 1; }
    }
    if (sz >= 8 && (map[0] == 0 && map[1] == 'a' && map[2] == 's' && map[3] == 'm') && rex_rd32(map + 4) == 1) {
        *fmt = BC_FMT_WASM;
        return 1;
    }
    DexInfo dx;
    if (dex_open(map, sz, &dx)) { *fmt = BC_FMT_DEX; return 1; }
    if (sz >= 64 && map[0] == 'M' && map[1] == 'Z' && clr_pe_runtime_present(map, sz)) {
        *fmt = BC_FMT_CLR;
        return 1;
    }
    return 0;
}

/* Per-format list/detail entry points. */
static int bc_jvm_list(Buf *out, const uint8_t *map, size_t sz, uint64_t cursor,
                       uint64_t limit, const uint8_t *filter, size_t filter_len);
static int bc_jvm_detail(Buf *out, const uint8_t *map, size_t sz, uint64_t cursor,
                         uint64_t limit, uint64_t line_limit,
                         const uint8_t *selector, size_t selector_len);
static int bc_dex_list(Buf *out, const uint8_t *map, size_t sz, uint64_t cursor,
                       uint64_t limit, const uint8_t *filter, size_t filter_len);
static int bc_dex_detail(Buf *out, const uint8_t *map, size_t sz, uint64_t cursor,
                         uint64_t limit, uint64_t line_limit,
                         const uint8_t *selector, size_t selector_len);
static int bc_wasm_list(Buf *out, const uint8_t *map, size_t sz, uint64_t cursor,
                        uint64_t limit, const uint8_t *filter, size_t filter_len);
static int bc_wasm_detail(Buf *out, const uint8_t *map, size_t sz, uint64_t cursor,
                          uint64_t limit, uint64_t line_limit,
                          const uint8_t *selector, size_t selector_len);
static int bc_clr_list(Buf *out, const uint8_t *map, size_t sz, uint64_t cursor,
                       uint64_t limit, const uint8_t *filter, size_t filter_len);
static int bc_clr_detail(Buf *out, const uint8_t *map, size_t sz, uint64_t cursor,
                         uint64_t limit, uint64_t line_limit,
                         const uint8_t *selector, size_t selector_len);

static int bc_selector_index(const uint8_t *sel, size_t len, uint64_t *out)
{
    if (!sel || len < 2 || sel[0] != '#')
        return 0;
    uint64_t v = 0;
    size_t i = 1;
    if (len >= 3 && sel[1] == '0' && (sel[2] == 'x' || sel[2] == 'X')) {
        i = 3;
        if (i >= len) return 0;
        for (; i < len; ++i) {
            uint8_t c = sel[i];
            uint64_t d;
            if (c >= '0' && c <= '9') d = (uint64_t)(c - '0');
            else if (c >= 'a' && c <= 'f') d = (uint64_t)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') d = (uint64_t)(c - 'A' + 10);
            else return 0;
            if (v > (UINT64_MAX - d) / 16) return 0;
            v = v * 16 + d;
        }
    } else {
        for (; i < len; ++i) {
            uint8_t c = sel[i];
            if (c < '0' || c > '9') return 0;
            uint64_t d = (uint64_t)(c - '0');
            if (v > (UINT64_MAX - d) / 10) return 0;
            v = v * 10 + d;
        }
    }
    *out = v;
    return 1;
}

static int bc_filter_match(const uint8_t *data, size_t len,
                           const uint8_t *filter, size_t filter_len)
{
    if (!filter_len)
        return 1;
    if (!data || len < filter_len)
        return 0;
    return memmem(data, len, filter, filter_len) != NULL;
}

static int emit_bytecode_query(Buf *out, const uint8_t *path, size_t path_len,
                               uint64_t cursor, uint64_t limit,
                               const uint8_t *filter, size_t filter_len)
{
    if (limit == 0) limit = 64;
    if (limit > 512) limit = 512;
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK)
        return rc;
    int fmt = BC_FMT_NONE;
    if (!bc_detect_format(map, sz, &fmt)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    int r;
    if (fmt == BC_FMT_JVM)
        r = bc_jvm_list(out, map, sz, cursor, limit, filter, filter_len);
    else if (fmt == BC_FMT_DEX)
        r = bc_dex_list(out, map, sz, cursor, limit, filter, filter_len);
    else if (fmt == BC_FMT_CLR)
        r = bc_clr_list(out, map, sz, cursor, limit, filter, filter_len);
    else
        r = bc_wasm_list(out, map, sz, cursor, limit, filter, filter_len);
    fmt_close_map(map, sz);
    return r;
}

static int emit_bytecodemethod_query(Buf *out, const uint8_t *path, size_t path_len,
                                     uint64_t cursor, uint64_t limit,
                                     uint64_t line_limit,
                                     const uint8_t *selector, size_t selector_len)
{
    if (limit == 0) limit = 512;
    if (limit > 4096) limit = 4096;
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK)
        return rc;
    int fmt = BC_FMT_NONE;
    if (!bc_detect_format(map, sz, &fmt)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    int r;
    if (fmt == BC_FMT_JVM)
        r = bc_jvm_detail(out, map, sz, cursor, limit, line_limit,
                          selector, selector_len);
    else if (fmt == BC_FMT_DEX)
        r = bc_dex_detail(out, map, sz, cursor, limit, line_limit,
                          selector, selector_len);
    else if (fmt == BC_FMT_CLR)
        r = bc_clr_detail(out, map, sz, cursor, limit, line_limit,
                          selector, selector_len);
    else
        r = bc_wasm_detail(out, map, sz, cursor, limit, line_limit,
                           selector, selector_len);
    fmt_close_map(map, sz);
    return r;
}
