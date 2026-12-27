/* WebAssembly bytecode analysis. */

#define BC_WASM_MAX_FUNCS 4096u
#define BC_WASM_MAX_TYPES 4096u
#define BC_WASM_MAX_LABELS 1024u

typedef struct {
    const uint8_t *params;
    const uint8_t *results;
    uint32_t nparams, nresults;
} BcWasmType;

typedef struct {
    const uint8_t *module;
    size_t module_len;
    const uint8_t *field;
    size_t field_len;
    uint32_t type_index;
} BcWasmImport;

typedef struct {
    const uint8_t *name;
    size_t name_len;
    uint32_t func_index;
} BcWasmExport;

typedef struct {
    uint32_t func_index;
    const uint8_t *name;
    size_t name_len;
} BcWasmName;

typedef struct {
    size_t body_offset;
    uint32_t body_size;
    size_t insn_offset;
    uint32_t insn_size;
    uint32_t locals;
} BcWasmBody;

typedef struct {
    const uint8_t *map;
    size_t sz;
    BcWasmType *types;
    size_t ntypes;
    BcWasmImport *imports;
    size_t nimports;
    uint32_t *func_types;
    size_t ndefined;
    size_t defined_total;
    uint32_t imported_total;
    BcWasmExport *exports;
    size_t nexports;
    BcWasmName *names;
    size_t nnames;
    BcWasmBody *bodies;
    size_t nbodies;
    uint32_t have_start;
    uint32_t start_func;
    int truncated;
    int malformed;
} BcWasm;

static void bc_wasm_free(BcWasm *w)
{
    if (!w) return;
    free(w->types);
    free(w->imports);
    free(w->func_types);
    free(w->exports);
    free(w->names);
    free(w->bodies);
    memset(w, 0, sizeof *w);
}

static int bc_wasm_sec_bounds(const uint8_t *p, size_t sz, size_t *pos, size_t *len)
{
    uint64_t l = 0;
    if (!fmt_uleb(p, sz, pos, &l) || l > sz - *pos)
        return 0;
    *len = (size_t)l;
    return 1;
}

static int bc_wasm_rd_blocktype(const uint8_t *p, size_t sz, size_t *pos,
                                uint32_t *kind, int64_t *type_idx)
{
    if (*pos >= sz) return 0;
    uint8_t b = p[*pos];
    if (b == 0x40 || b == 0x7f || b == 0x7e || b == 0x7d || b == 0x7c
        || b == 0x7b || b == 0x70 || b == 0x6f) {
        (*pos)++;
        *kind = b;
        *type_idx = -1;
        return 1;
    }
    /* signed 33-bit type index (encoded as signed LEB) */
    int64_t v = 0;
    unsigned shift = 0;
    for (int i = 0; i < 5; ++i) {
        if (*pos >= sz) return 0;
        uint8_t c = p[(*pos)++];
        v |= (int64_t)(c & 0x7f) << shift;
        shift += 7;
        if (!(c & 0x80)) {
            if (shift < 64 && (c & 0x40)) v |= -(1LL << shift);
            *kind = 0x100;
            *type_idx = v;
            return 1;
        }
    }
    return 0;
}

static int bc_wasm_parse(const uint8_t *map, size_t sz, BcWasm *w)
{
    memset(w, 0, sizeof *w);
    if (sz < 8 || !(map[0] == 0 && map[1] == 'a' && map[2] == 's' && map[3] == 'm') || rex_rd32(map + 4) != 1)
        return 0;
    w->map = map;
    w->sz = sz;
    w->types = calloc(BC_WASM_MAX_TYPES, sizeof *w->types);
    w->imports = calloc(BC_WASM_MAX_FUNCS, sizeof *w->imports);
    w->func_types = calloc(BC_WASM_MAX_FUNCS, sizeof *w->func_types);
    w->exports = calloc(BC_WASM_MAX_FUNCS, sizeof *w->exports);
    w->names = calloc(BC_WASM_MAX_FUNCS, sizeof *w->names);
    w->bodies = calloc(BC_WASM_MAX_FUNCS, sizeof *w->bodies);
    if (!w->types || !w->imports || !w->func_types || !w->exports
        || !w->names || !w->bodies) {
        bc_wasm_free(w);
        return 0;
    }
    size_t pos = 8;
    while (pos < sz) {
        if (pos >= sz) break;
        uint8_t id = map[pos++];
        size_t slen = 0;
        if (!bc_wasm_sec_bounds(map, sz, &pos, &slen)) {
            w->malformed = 1;
            break;
        }
        const uint8_t *sp = map + pos;
        size_t send = pos + slen;
        pos = send;
        size_t p = 0;
        if (id == 1) { /* type */
            uint64_t cnt = 0;
            if (!fmt_uleb(sp, slen, &p, &cnt) || cnt > BC_WASM_MAX_TYPES) {
                w->truncated = 1; continue;
            }
            for (uint64_t k = 0; k < cnt; ++k) {
                if (p >= slen || sp[p++] != 0x60) { w->malformed = 1; break; }
                uint64_t np = 0, nr = 0;
                if (!fmt_uleb(sp, slen, &p, &np)) { w->malformed = 1; break; }
                if (np > slen - p) { w->malformed = 1; break; }
                const uint8_t *pp = sp + p;
                p += (size_t)np;
                if (!fmt_uleb(sp, slen, &p, &nr)) { w->malformed = 1; break; }
                if (nr > slen - p) { w->malformed = 1; break; }
                const uint8_t *rp = sp + p;
                p += (size_t)nr;
                if (w->ntypes < BC_WASM_MAX_TYPES) {
                    BcWasmType *t = &w->types[w->ntypes++];
                    t->params = pp;
                    t->nparams = (uint32_t)np;
                    t->results = rp;
                    t->nresults = (uint32_t)nr;
                }
            }
        } else if (id == 2) { /* import */
            uint64_t cnt = 0;
            if (!fmt_uleb(sp, slen, &p, &cnt)) { w->malformed = 1; continue; }
            for (uint64_t k = 0; k < cnt; ++k) {
                const uint8_t *mod = NULL, *fld = NULL;
                size_t ml = 0, fl = 0;
                if (!wasm_rd_name(sp, slen, &p, &mod, &ml)
                    || !wasm_rd_name(sp, slen, &p, &fld, &fl)
                    || p >= slen) { w->malformed = 1; break; }
                uint8_t kind = sp[p++];
                if (kind == 0) {
                    uint64_t ti = 0;
                    if (!fmt_uleb(sp, slen, &p, &ti)) { w->malformed = 1; break; }
                    if (w->imported_total < BC_WASM_MAX_FUNCS) {
                        BcWasmImport *im = &w->imports[w->nimports++];
                        im->module = mod; im->module_len = ml;
                        im->field = fld; im->field_len = fl;
                        im->type_index = (uint32_t)ti;
                    } else {
                        w->truncated = 1;
                    }
                    w->imported_total++;
                } else if (kind == 1) { /* table */
                    if (p >= slen) { w->malformed = 1; break; }
                    p++; /* reftype */
                    uint64_t flg = 0, mn = 0, mx = 0;
                    if (!fmt_uleb(sp, slen, &p, &flg)
                        || !fmt_uleb(sp, slen, &p, &mn)) { w->malformed = 1; break; }
                    if ((flg & 1) && !fmt_uleb(sp, slen, &p, &mx)) { w->malformed = 1; break; }
                } else if (kind == 2) { /* memory */
                    uint64_t flg = 0, mn = 0, mx = 0;
                    if (!fmt_uleb(sp, slen, &p, &flg)
                        || !fmt_uleb(sp, slen, &p, &mn)) { w->malformed = 1; break; }
                    if ((flg & 1) && !fmt_uleb(sp, slen, &p, &mx)) { w->malformed = 1; break; }
                } else if (kind == 3) { /* global */
                    if (p + 2 > slen) { w->malformed = 1; break; }
                    p += 2;
                } else if (kind == 4) { /* tag */
                    uint64_t ti = 0;
                    if (p >= slen) { w->malformed = 1; break; }
                    p++;
                    if (!fmt_uleb(sp, slen, &p, &ti)) { w->malformed = 1; break; }
                } else {
                    w->malformed = 1;
                    break;
                }
            }
        } else if (id == 3) { /* function */
            uint64_t cnt = 0;
            if (!fmt_uleb(sp, slen, &p, &cnt)) { w->malformed = 1; continue; }
            w->defined_total = (size_t)cnt;
            for (uint64_t k = 0; k < cnt; ++k) {
                uint64_t ti = 0;
                if (!fmt_uleb(sp, slen, &p, &ti)) { w->malformed = 1; break; }
                if (w->ndefined < BC_WASM_MAX_FUNCS)
                    w->func_types[w->ndefined++] = (uint32_t)ti;
                else { w->truncated = 1; break; }
            }
        } else if (id == 7) { /* export */
            uint64_t cnt = 0;
            if (!fmt_uleb(sp, slen, &p, &cnt)) { w->malformed = 1; continue; }
            for (uint64_t k = 0; k < cnt; ++k) {
                const uint8_t *nm = NULL;
                size_t nl = 0;
                if (!wasm_rd_name(sp, slen, &p, &nm, &nl) || p >= slen) {
                    w->malformed = 1; break;
                }
                uint8_t kind = sp[p++];
                uint64_t idx = 0;
                if (!fmt_uleb(sp, slen, &p, &idx)) { w->malformed = 1; break; }
                if (kind == 0) {
                    if (w->nexports < BC_WASM_MAX_FUNCS) {
                        BcWasmExport *e = &w->exports[w->nexports++];
                        e->name = nm; e->name_len = nl; e->func_index = (uint32_t)idx;
                    } else w->truncated = 1;
                }
            }
        } else if (id == 8) { /* start */
            uint64_t idx = 0;
            if (fmt_uleb(sp, slen, &p, &idx)) {
                w->have_start = 1;
                w->start_func = (uint32_t)idx;
            }
        } else if (id == 10) { /* code */
            uint64_t cnt = 0;
            if (!fmt_uleb(sp, slen, &p, &cnt)) { w->malformed = 1; continue; }
            for (uint64_t k = 0; k < cnt; ++k) {
                uint64_t bsize = 0;
                if (!fmt_uleb(sp, slen, &p, &bsize) || bsize > slen - p) {
                    w->malformed = 1; break;
                }
                size_t bstart = p;
                size_t bend = p + (size_t)bsize;
                size_t bp = bstart;
                uint64_t ldecl = 0, locals = 0;
                int ok = fmt_uleb(sp, bend, &bp, &ldecl);
                if (ok && ldecl <= 100000) {
                    for (uint64_t j = 0; j < ldecl; ++j) {
                        uint64_t n = 0;
                        if (!fmt_uleb(sp, bend, &bp, &n) || bp >= bend) { ok = 0; break; }
                        bp++;
                        if (n > 1000000) { ok = 0; break; }
                        locals += n;
                    }
                } else ok = 0;
                if (!ok) { w->malformed = 1; p = bend; break; }
                if (w->nbodies < BC_WASM_MAX_FUNCS) {
                    BcWasmBody *b = &w->bodies[w->nbodies++];
                    b->body_offset = (size_t)(sp - map) + bstart;
                    b->body_size = (uint32_t)bsize;
                    b->insn_offset = (size_t)(sp - map) + bp;
                    b->insn_size = (uint32_t)(bend - bp);
                    b->locals = (uint32_t)(locals > UINT32_MAX ? UINT32_MAX : locals);
                } else w->truncated = 1;
                p = bend;
            }
        } else if (id == 0) { /* custom name section */
            const uint8_t *cn = NULL;
            size_t cnl = 0;
            if (wasm_rd_name(sp, slen, &p, &cn, &cnl) && cnl == 4
                && memcmp(cn, "name", 4) == 0) {
                while (p < slen) {
                    uint8_t sid = sp[p++];
                    size_t ssz = 0;
                    if (!bc_wasm_sec_bounds(sp, slen, &p, &ssz)) break;
                    size_t sp2 = p, send2 = p + ssz;
                    p = send2;
                    if (sid == 1) { /* function names */
                        uint64_t n = 0;
                        if (!fmt_uleb(sp, send2, &sp2, &n)) continue;
                        for (uint64_t k = 0; k < n; ++k) {
                            uint64_t fi = 0;
                            const uint8_t *nm = NULL;
                            size_t nl = 0;
                            if (!fmt_uleb(sp, send2, &sp2, &fi)
                                || !wasm_rd_name(sp, send2, &sp2, &nm, &nl))
                                break;
                            if (w->nnames < BC_WASM_MAX_FUNCS) {
                                BcWasmName *bn = &w->names[w->nnames++];
                                bn->func_index = (uint32_t)fi;
                                bn->name = nm; bn->name_len = nl;
                            } else w->truncated = 1;
                        }
                    }
                }
            }
        }
    }
    return !w->malformed || w->ntypes || w->nimports || w->nbodies;
}

static const char *bc_wasm_valtype_name(uint8_t t)
{
    switch (t) {
    case 0x7f: return "i32";
    case 0x7e: return "i64";
    case 0x7d: return "f32";
    case 0x7c: return "f64";
    case 0x7b: return "v128";
    case 0x70: return "funcref";
    case 0x6f: return "externref";
    case 0x40: return "empty";
    default: return "type?";
    }
}

static void bc_wasm_type_text(const BcWasm *w, uint32_t ti, Buf *out)
{
    buf_reset(out);
    if (ti >= w->ntypes) { buf_lit(out, "type?"); return; }
    const BcWasmType *t = &w->types[ti];
    buf_ch(out, '(');
    for (uint32_t i = 0; i < t->nparams && i < 64; ++i) {
        if (i) buf_lit(out, ", ");
        buf_lit(out, bc_wasm_valtype_name(t->params[i]));
    }
    if (t->nparams > 64) buf_lit(out, ", ...");
    buf_lit(out, ") -> ");
    if (!t->nresults) { buf_lit(out, "()"); return; }
    buf_ch(out, '(');
    for (uint32_t i = 0; i < t->nresults && i < 16; ++i) {
        if (i) buf_lit(out, ", ");
        buf_lit(out, bc_wasm_valtype_name(t->results[i]));
    }
    if (t->nresults > 16) buf_lit(out, ", ...");
    buf_ch(out, ')');
}

static int64_t bc_wasm_func_type(const BcWasm *w, uint32_t fidx)
{
    if (fidx < w->imported_total) {
        if (fidx < w->nimports)
            return (int64_t)w->imports[fidx].type_index;
        return -1;
    }
    uint64_t di = (uint64_t)fidx - w->imported_total;
    if (di < w->ndefined) return (int64_t)w->func_types[di];
    return -1;
}

static void bc_wasm_func_name(const BcWasm *w, uint32_t fidx, Buf *out)
{
    buf_reset(out);
    if (fidx < w->imported_total) {
        if (fidx < w->nimports) {
            const BcWasmImport *im = &w->imports[fidx];
            buf_put(out, im->field ? im->field : (const uint8_t *)"", im->field_len);
            return;
        }
    } else {
        for (size_t i = 0; i < w->nexports; ++i) {
            if (w->exports[i].func_index == fidx) {
                buf_put(out, w->exports[i].name, w->exports[i].name_len);
                return;
            }
        }
        for (size_t i = 0; i < w->nnames; ++i) {
            if (w->names[i].func_index == fidx) {
                buf_put(out, w->names[i].name, w->names[i].name_len);
                return;
            }
        }
    }
    buf_lit(out, "func");
    buf_dec(out, fidx);
}

static void bc_wasm_func_display(const BcWasm *w, uint32_t fidx, Buf *out)
{
    bc_wasm_func_name(w, fidx, out);
    if (!(out->len >= 4 && memcmp(out->data, "func", 4) == 0)) {
        Buf tmp = {0};
        buf_ch(&tmp, '$');
        buf_put(&tmp, out->data ? out->data : (const uint8_t *)"", out->len);
        free(out->data);
        *out = tmp;
    }
}

/* WASM opcode table */
enum {
    WK_NONE = 0, WK_BLOCKTYPE, WK_LABEL, WK_BRTABLE, WK_FUNC, WK_TYPE_TABLE,
    WK_TYPEIDX, WK_LOCAL, WK_GLOBAL, WK_TABLE, WK_MEMARG, WK_MEMIDX,
    WK_I32, WK_I64, WK_F32, WK_F64, WK_REFNULL, WK_REFFUNC, WK_SELECTT, WK_FC,
};

typedef struct {
    const char *mn;
    uint8_t kind;
} BcWasmOp;

static const BcWasmOp bc_wasm_ops[0xfd] = {
#define WOP(n, name, kind) [n] = {name, kind}
    WOP(0x00, "unreachable", WK_NONE), WOP(0x01, "nop", WK_NONE),
    WOP(0x02, "block", WK_BLOCKTYPE), WOP(0x03, "loop", WK_BLOCKTYPE),
    WOP(0x04, "if", WK_BLOCKTYPE), WOP(0x05, "else", WK_NONE),
    WOP(0x0b, "end", WK_NONE), WOP(0x0c, "br", WK_LABEL),
    WOP(0x0d, "br_if", WK_LABEL), WOP(0x0e, "br_table", WK_BRTABLE),
    WOP(0x0f, "return", WK_NONE), WOP(0x10, "call", WK_FUNC),
    WOP(0x11, "call_indirect", WK_TYPE_TABLE),
    WOP(0x12, "return_call", WK_FUNC),
    WOP(0x13, "return_call_indirect", WK_TYPE_TABLE),
    WOP(0x14, "call_ref", WK_TYPEIDX), WOP(0x15, "return_call_ref", WK_TYPEIDX),
    WOP(0x1a, "drop", WK_NONE), WOP(0x1b, "select", WK_NONE),
    WOP(0x1c, "select", WK_SELECTT),
    WOP(0x20, "local.get", WK_LOCAL), WOP(0x21, "local.set", WK_LOCAL),
    WOP(0x22, "local.tee", WK_LOCAL), WOP(0x23, "global.get", WK_GLOBAL),
    WOP(0x24, "global.set", WK_GLOBAL), WOP(0x25, "table.get", WK_TABLE),
    WOP(0x26, "table.set", WK_TABLE),
    WOP(0x28, "i32.load", WK_MEMARG), WOP(0x29, "i64.load", WK_MEMARG),
    WOP(0x2a, "f32.load", WK_MEMARG), WOP(0x2b, "f64.load", WK_MEMARG),
    WOP(0x2c, "i32.load8_s", WK_MEMARG), WOP(0x2d, "i32.load8_u", WK_MEMARG),
    WOP(0x2e, "i32.load16_s", WK_MEMARG), WOP(0x2f, "i32.load16_u", WK_MEMARG),
    WOP(0x30, "i64.load8_s", WK_MEMARG), WOP(0x31, "i64.load8_u", WK_MEMARG),
    WOP(0x32, "i64.load16_s", WK_MEMARG), WOP(0x33, "i64.load16_u", WK_MEMARG),
    WOP(0x34, "i64.load32_s", WK_MEMARG), WOP(0x35, "i64.load32_u", WK_MEMARG),
    WOP(0x36, "i32.store", WK_MEMARG), WOP(0x37, "i64.store", WK_MEMARG),
    WOP(0x38, "f32.store", WK_MEMARG), WOP(0x39, "f64.store", WK_MEMARG),
    WOP(0x3a, "i32.store8", WK_MEMARG), WOP(0x3b, "i32.store16", WK_MEMARG),
    WOP(0x3c, "i64.store8", WK_MEMARG), WOP(0x3d, "i64.store16", WK_MEMARG),
    WOP(0x3e, "i64.store32", WK_MEMARG),
    WOP(0x3f, "memory.size", WK_MEMIDX), WOP(0x40, "memory.grow", WK_MEMIDX),
    WOP(0x41, "i32.const", WK_I32), WOP(0x42, "i64.const", WK_I64),
    WOP(0x43, "f32.const", WK_F32), WOP(0x44, "f64.const", WK_F64),
    WOP(0x45, "i32.eqz", WK_NONE), WOP(0x46, "i32.eq", WK_NONE),
    WOP(0x47, "i32.ne", WK_NONE), WOP(0x48, "i32.lt_s", WK_NONE),
    WOP(0x49, "i32.lt_u", WK_NONE), WOP(0x4a, "i32.gt_s", WK_NONE),
    WOP(0x4b, "i32.gt_u", WK_NONE), WOP(0x4c, "i32.le_s", WK_NONE),
    WOP(0x4d, "i32.le_u", WK_NONE), WOP(0x4e, "i32.ge_s", WK_NONE),
    WOP(0x4f, "i32.ge_u", WK_NONE), WOP(0x50, "i64.eqz", WK_NONE),
    WOP(0x51, "i64.eq", WK_NONE), WOP(0x52, "i64.ne", WK_NONE),
    WOP(0x53, "i64.lt_s", WK_NONE), WOP(0x54, "i64.lt_u", WK_NONE),
    WOP(0x55, "i64.gt_s", WK_NONE), WOP(0x56, "i64.gt_u", WK_NONE),
    WOP(0x57, "i64.le_s", WK_NONE), WOP(0x58, "i64.le_u", WK_NONE),
    WOP(0x59, "i64.ge_s", WK_NONE), WOP(0x5a, "i64.ge_u", WK_NONE),
    WOP(0x5b, "f32.eq", WK_NONE), WOP(0x5c, "f32.ne", WK_NONE),
    WOP(0x5d, "f32.lt", WK_NONE), WOP(0x5e, "f32.gt", WK_NONE),
    WOP(0x5f, "f32.le", WK_NONE), WOP(0x60, "f32.ge", WK_NONE),
    WOP(0x61, "f64.eq", WK_NONE), WOP(0x62, "f64.ne", WK_NONE),
    WOP(0x63, "f64.lt", WK_NONE), WOP(0x64, "f64.gt", WK_NONE),
    WOP(0x65, "f64.le", WK_NONE), WOP(0x66, "f64.ge", WK_NONE),
    WOP(0x67, "i32.clz", WK_NONE), WOP(0x68, "i32.ctz", WK_NONE),
    WOP(0x69, "i32.popcnt", WK_NONE), WOP(0x6a, "i32.add", WK_NONE),
    WOP(0x6b, "i32.sub", WK_NONE), WOP(0x6c, "i32.mul", WK_NONE),
    WOP(0x6d, "i32.div_s", WK_NONE), WOP(0x6e, "i32.div_u", WK_NONE),
    WOP(0x6f, "i32.rem_s", WK_NONE), WOP(0x70, "i32.rem_u", WK_NONE),
    WOP(0x71, "i32.and", WK_NONE), WOP(0x72, "i32.or", WK_NONE),
    WOP(0x73, "i32.xor", WK_NONE), WOP(0x74, "i32.shl", WK_NONE),
    WOP(0x75, "i32.shr_s", WK_NONE), WOP(0x76, "i32.shr_u", WK_NONE),
    WOP(0x77, "i32.rotl", WK_NONE), WOP(0x78, "i32.rotr", WK_NONE),
    WOP(0x79, "i64.clz", WK_NONE), WOP(0x7a, "i64.ctz", WK_NONE),
    WOP(0x7b, "i64.popcnt", WK_NONE), WOP(0x7c, "i64.add", WK_NONE),
    WOP(0x7d, "i64.sub", WK_NONE), WOP(0x7e, "i64.mul", WK_NONE),
    WOP(0x7f, "i64.div_s", WK_NONE), WOP(0x80, "i64.div_u", WK_NONE),
    WOP(0x81, "i64.rem_s", WK_NONE), WOP(0x82, "i64.rem_u", WK_NONE),
    WOP(0x83, "i64.and", WK_NONE), WOP(0x84, "i64.or", WK_NONE),
    WOP(0x85, "i64.xor", WK_NONE), WOP(0x86, "i64.shl", WK_NONE),
    WOP(0x87, "i64.shr_s", WK_NONE), WOP(0x88, "i64.shr_u", WK_NONE),
    WOP(0x89, "i64.rotl", WK_NONE), WOP(0x8a, "i64.rotr", WK_NONE),
    WOP(0x8b, "f32.abs", WK_NONE), WOP(0x8c, "f32.neg", WK_NONE),
    WOP(0x8d, "f32.ceil", WK_NONE), WOP(0x8e, "f32.floor", WK_NONE),
    WOP(0x8f, "f32.trunc", WK_NONE), WOP(0x90, "f32.nearest", WK_NONE),
    WOP(0x91, "f32.sqrt", WK_NONE), WOP(0x92, "f32.add", WK_NONE),
    WOP(0x93, "f32.sub", WK_NONE), WOP(0x94, "f32.mul", WK_NONE),
    WOP(0x95, "f32.div", WK_NONE), WOP(0x96, "f32.min", WK_NONE),
    WOP(0x97, "f32.max", WK_NONE), WOP(0x98, "f32.copysign", WK_NONE),
    WOP(0x99, "f64.abs", WK_NONE), WOP(0x9a, "f64.neg", WK_NONE),
    WOP(0x9b, "f64.ceil", WK_NONE), WOP(0x9c, "f64.floor", WK_NONE),
    WOP(0x9d, "f64.trunc", WK_NONE), WOP(0x9e, "f64.nearest", WK_NONE),
    WOP(0x9f, "f64.sqrt", WK_NONE), WOP(0xa0, "f64.add", WK_NONE),
    WOP(0xa1, "f64.sub", WK_NONE), WOP(0xa2, "f64.mul", WK_NONE),
    WOP(0xa3, "f64.div", WK_NONE), WOP(0xa4, "f64.min", WK_NONE),
    WOP(0xa5, "f64.max", WK_NONE), WOP(0xa6, "f64.copysign", WK_NONE),
    WOP(0xa7, "i32.wrap_i64", WK_NONE), WOP(0xa8, "i32.trunc_f32_s", WK_NONE),
    WOP(0xa9, "i32.trunc_f32_u", WK_NONE), WOP(0xaa, "i32.trunc_f64_s", WK_NONE),
    WOP(0xab, "i32.trunc_f64_u", WK_NONE), WOP(0xac, "i64.extend_i32_s", WK_NONE),
    WOP(0xad, "i64.extend_i32_u", WK_NONE), WOP(0xae, "i64.trunc_f32_s", WK_NONE),
    WOP(0xaf, "i64.trunc_f32_u", WK_NONE), WOP(0xb0, "i64.trunc_f64_s", WK_NONE),
    WOP(0xb1, "i64.trunc_f64_u", WK_NONE), WOP(0xb2, "f32.convert_i32_s", WK_NONE),
    WOP(0xb3, "f32.convert_i32_u", WK_NONE), WOP(0xb4, "f32.convert_i64_s", WK_NONE),
    WOP(0xb5, "f32.convert_i64_u", WK_NONE), WOP(0xb6, "f32.demote_f64", WK_NONE),
    WOP(0xb7, "f64.convert_i32_s", WK_NONE), WOP(0xb8, "f64.convert_i32_u", WK_NONE),
    WOP(0xb9, "f64.convert_i64_s", WK_NONE), WOP(0xba, "f64.convert_i64_u", WK_NONE),
    WOP(0xbb, "f64.promote_f32", WK_NONE), WOP(0xbc, "i32.reinterpret_f32", WK_NONE),
    WOP(0xbd, "i64.reinterpret_f64", WK_NONE), WOP(0xbe, "f32.reinterpret_i32", WK_NONE),
    WOP(0xbf, "f64.reinterpret_i64", WK_NONE), WOP(0xc0, "i32.extend8_s", WK_NONE),
    WOP(0xc1, "i32.extend16_s", WK_NONE), WOP(0xc2, "i64.extend8_s", WK_NONE),
    WOP(0xc3, "i64.extend16_s", WK_NONE), WOP(0xc4, "i64.extend32_s", WK_NONE),
    WOP(0xd0, "ref.null", WK_REFNULL), WOP(0xd1, "ref.is_null", WK_NONE),
    WOP(0xd2, "ref.func", WK_REFFUNC), WOP(0xd3, "ref.eq", WK_NONE),
    WOP(0xd4, "ref.as_non_null", WK_NONE),
    WOP(0xd5, "br_on_null", WK_LABEL), WOP(0xd6, "br_on_non_null", WK_LABEL),
    WOP(0xfc, "prefix_fc", WK_FC),
#undef WOP
};

static const char *bc_wasm_fc_name(uint32_t sub)
{
    switch (sub) {
    case 0: return "i32.trunc_sat_f32_s";
    case 1: return "i32.trunc_sat_f32_u";
    case 2: return "i32.trunc_sat_f64_s";
    case 3: return "i32.trunc_sat_f64_u";
    case 4: return "i64.trunc_sat_f32_s";
    case 5: return "i64.trunc_sat_f32_u";
    case 6: return "i64.trunc_sat_f64_s";
    case 7: return "i64.trunc_sat_f64_u";
    case 8: return "memory.init";
    case 9: return "data.drop";
    case 10: return "memory.copy";
    case 11: return "memory.fill";
    case 12: return "table.init";
    case 13: return "elem.drop";
    case 14: return "table.copy";
    case 15: return "table.grow";
    case 16: return "table.size";
    case 17: return "table.fill";
    default: return "unknown_fc";
    }
}

typedef struct {
    uint8_t kind; /* 0 block, 1 loop, 2 if, 3 function */
    uint32_t start_idx;
    uint32_t else_idx;
    uint32_t end_idx;
    uint8_t has_else;
} BcWasmFrame;

static int bc_sleb(const uint8_t *p, size_t sz, size_t *pos, int64_t *out)
{
    int64_t v = 0;
    unsigned shift = 0;
    for (int i = 0; i < 10; ++i) {
        if (*pos >= sz) return 0;
        uint8_t b = p[(*pos)++];
        if (shift < 64)
            v |= (int64_t)(b & 0x7f) << shift;
        shift += 7;
        if (!(b & 0x80)) {
            if (shift < 64 && (b & 0x40)) v |= -(1LL << shift);
            *out = v;
            return 1;
        }
    }
    *out = v;
    return 1;
}

static int bc_wasm_decode(const BcWasm *w, size_t insn_off, size_t insn_len,
                          BcCode *bc)
{
    memset(bc, 0, sizeof *bc);
    if (insn_off > w->sz || insn_len > w->sz - insn_off)
        return 0;
    if (insn_len > (1u << 20)) {
        bc->truncated = 1;
        bc->stop_reason = "code_limit";
        return 0;
    }
    const uint8_t *code = w->map + insn_off;
    bc->code = code;
    bc->code_len = insn_len;
    BcWasmFrame *frames = calloc(BC_WASM_MAX_LABELS, sizeof *frames);
    uint32_t *ctrl = calloc(BC_WASM_MAX_LABELS, sizeof *ctrl);
    if (!frames || !ctrl) {
        free(frames); free(ctrl);
        bc->stop_reason = "allocation_failed";
        return 0;
    }
    int nlabels = 1;
    frames[0].kind = 3;
    frames[0].start_idx = 0;
    frames[0].end_idx = UINT32_MAX;
    ctrl[0] = 0;
    int ctrl_top = 1;
    size_t pos = 0;
    int func_ended = 0;
    while (pos < insn_len) {
        size_t start = pos;
        uint8_t op = code[pos++];
        const BcWasmOp *wo = (op <= 0xc4 || op == 0xfc) ? &bc_wasm_ops[op] : NULL;
        if (!wo || !wo->mn) {
            bc->decode_errors++;
            bc->stop_reason = "unsupported_opcode";
            bc->unsupported++;
            break;
        }
        if (op == 0xfd || op == 0xfe) {
            bc->decode_errors++;
            bc->stop_reason = "unsupported_opcode";
            bc->unsupported++;
            break;
        }
        BcInsn in;
        memset(&in, 0, sizeof in);
        in.off = (uint32_t)start;
        in.op = op;
        in.target = -1;
        uint64_t u64 = 0;
        int64_t s64 = 0;
        int ok = 1;
        int label_id = -1;
        switch (wo->kind) {
        case WK_NONE: break;
        case WK_BLOCKTYPE: {
            uint32_t bk = 0; int64_t tix = -1;
            if (!bc_wasm_rd_blocktype(code, insn_len, &pos, &bk, &tix)) { ok = 0; break; }
            in.a = bk;
            in.b = tix >= 0 ? (uint32_t)tix : 0;
            break;
        }
        case WK_LABEL: {
            if (!fmt_uleb(code, insn_len, &pos, &u64)) { ok = 0; break; }
            if (u64 < (uint64_t)ctrl_top) label_id = (int)ctrl[ctrl_top - 1 - (int)u64];
            else { bc->decode_errors++; label_id = -1; }
            in.target = label_id;
            break;
        }
        case WK_BRTABLE: {
            if (!fmt_uleb(code, insn_len, &pos, &u64)) { ok = 0; break; }
            uint64_t n = u64;
            if (n > 4096) { ok = 0; break; }
            uint32_t sw_start = (uint32_t)bc->nsw;
            for (uint64_t k = 0; k < n; ++k) {
                uint64_t depth = 0;
                if (!fmt_uleb(code, insn_len, &pos, &depth)) { ok = 0; break; }
                int lid = -1;
                if (depth < (uint64_t)ctrl_top) lid = (int)ctrl[ctrl_top - 1 - (int)depth];
                else bc->decode_errors++;
                if (!bc_add_switch(bc, (int64_t)k, lid)) { ok = 0; break; }
            }
            if (!ok) { bc->nsw = sw_start; break; }
            uint64_t ddepth = 0;
            if (!fmt_uleb(code, insn_len, &pos, &ddepth)) { ok = 0; break; }
            if (ddepth < (uint64_t)ctrl_top) label_id = (int)ctrl[ctrl_top - 1 - (int)ddepth];
            else { bc->decode_errors++; label_id = -1; }
            in.target = label_id;
            in.sw_off = sw_start;
            in.sw_n = (uint16_t)(bc->nsw - sw_start);
            break;
        }
        case WK_FUNC:
            if (!fmt_uleb(code, insn_len, &pos, &u64)) { ok = 0; break; }
            in.a = (uint32_t)u64;
            break;
        case WK_TYPE_TABLE:
            if (!fmt_uleb(code, insn_len, &pos, &u64)) { ok = 0; break; }
            in.a = (uint32_t)u64;
            if (!fmt_uleb(code, insn_len, &pos, &u64)) { ok = 0; break; }
            in.b = (uint32_t)u64;
            break;
        case WK_TYPEIDX:
            if (!fmt_uleb(code, insn_len, &pos, &u64)) { ok = 0; break; }
            in.a = (uint32_t)u64;
            break;
        case WK_LOCAL: case WK_GLOBAL: case WK_TABLE: case WK_MEMIDX:
            if (!fmt_uleb(code, insn_len, &pos, &u64)) { ok = 0; break; }
            in.a = (uint32_t)u64;
            break;
        case WK_MEMARG: {
            uint64_t al = 0, off = 0;
            if (!fmt_uleb(code, insn_len, &pos, &al)
                || !fmt_uleb(code, insn_len, &pos, &off)) { ok = 0; break; }
            in.a = (uint32_t)al;
            in.imm = (int64_t)off;
            break;
        }
        case WK_I32: {
            int64_t v = 0;
            if (!bc_sleb(code, insn_len, &pos, &v)) { ok = 0; break; }
            in.imm = (int32_t)v;
            break;
        }
        case WK_I64: {
            int64_t v = 0;
            if (!bc_sleb(code, insn_len, &pos, &v)) { ok = 0; break; }
            in.imm = v;
            break;
        }
        case WK_F32:
            if (pos + 4 > insn_len) { ok = 0; break; }
            in.a = rex_rd32(code + pos);
            pos += 4;
            break;
        case WK_F64:
            if (pos + 8 > insn_len) { ok = 0; break; }
            in.imm = (int64_t)rex_rd64(code + pos);
            pos += 8;
            break;
        case WK_REFNULL: {
            if (pos >= insn_len) { ok = 0; break; }
            uint8_t b = code[pos];
            if (b == 0x70 || b == 0x6f || b == 0x6e || b == 0x6d || b == 0x6c
                || b == 0x6b || b == 0x6a || b == 0x69 || b == 0x68) {
                pos++;
                in.a = b;
            } else {
                int64_t v = 0;
                if (!bc_sleb(code, insn_len, &pos, &v)) { ok = 0; break; }
                in.a = 0x100;
                in.b = (uint32_t)v;
            }
            break;
        }
        case WK_REFFUNC:
            if (!fmt_uleb(code, insn_len, &pos, &u64)) { ok = 0; break; }
            in.a = (uint32_t)u64;
            break;
        case WK_SELECTT: {
            if (!fmt_uleb(code, insn_len, &pos, &u64)) { ok = 0; break; }
            if (u64 > 32 || u64 > insn_len - pos) { ok = 0; break; }
            in.a = (uint32_t)u64;
            pos += (size_t)u64;
            break;
        }
        case WK_FC: {
            uint64_t sub = 0;
            if (!fmt_uleb(code, insn_len, &pos, &sub) || sub > 17) { ok = 0; break; }
            in.op = 0xfc0000u + (uint32_t)sub;
            if (sub <= 7) {
                /* no operands */
            } else if (sub == 8) {
                uint64_t a = 0, b = 0;
                if (!fmt_uleb(code, insn_len, &pos, &a)
                    || !fmt_uleb(code, insn_len, &pos, &b)) { ok = 0; break; }
                in.a = (uint32_t)a; in.b = (uint32_t)b;
            } else if (sub == 9 || sub == 13) {
                uint64_t a = 0;
                if (!fmt_uleb(code, insn_len, &pos, &a)) { ok = 0; break; }
                in.a = (uint32_t)a;
            } else if (sub == 10 || sub == 14) {
                uint64_t a = 0, b = 0;
                if (!fmt_uleb(code, insn_len, &pos, &a)
                    || !fmt_uleb(code, insn_len, &pos, &b)) { ok = 0; break; }
                in.a = (uint32_t)a; in.b = (uint32_t)b;
            } else if (sub == 11 || sub == 15 || sub == 16 || sub == 17) {
                uint64_t a = 0;
                if (!fmt_uleb(code, insn_len, &pos, &a)) { ok = 0; break; }
                in.a = (uint32_t)a;
            } else if (sub == 12) {
                uint64_t a = 0, b = 0;
                if (!fmt_uleb(code, insn_len, &pos, &a)
                    || !fmt_uleb(code, insn_len, &pos, &b)) { ok = 0; break; }
                in.a = (uint32_t)a; in.b = (uint32_t)b;
            }
            break;
        }
        default: ok = 0; break;
        }
        if (!ok || pos > insn_len) {
            bc->decode_errors++;
            bc->stop_reason = "truncated";
            break;
        }
        in.size = (uint32_t)(pos - start);
        if (op == 0x0c) in.flow = BC_FLOW_GOTO;
        else if (op == 0x0d) in.flow = BC_FLOW_COND;
        else if (op == 0x0e) in.flow = BC_FLOW_SWITCH;
        else if (op == 0x0f) in.flow = BC_FLOW_RETURN;
        else if (op == 0x12 || op == 0x13 || op == 0x15) in.flow = BC_FLOW_RETURN;
        else if (op == 0x04) in.flow = BC_FLOW_COND;
        else if (op == 0x00) in.flow = BC_FLOW_THROW;
        else if (op == 0x05) in.flow = BC_FLOW_GOTO;
        else in.flow = BC_FLOW_NORMAL;
        BcInsn *dst = bc_add_insn(bc);
        if (!dst) { bc->nsw = in.sw_off; break; }
        *dst = in;
        uint32_t idx = (uint32_t)(bc->nins - 1);
        if (op == 0x02 || op == 0x03 || op == 0x04) {
            if (nlabels >= (int)BC_WASM_MAX_LABELS) {
                bc->decode_errors++;
                bc->stop_reason = "label_limit";
                break;
            }
            int lid = nlabels++;
            frames[lid].kind = op == 0x02 ? 0 : op == 0x03 ? 1 : 2;
            frames[lid].start_idx = (uint32_t)bc->nins;
            frames[lid].else_idx = UINT32_MAX;
            frames[lid].end_idx = UINT32_MAX;
            frames[lid].has_else = 0;
            if (op == 0x04) dst->c = (uint32_t)lid;
            ctrl[ctrl_top++] = (uint32_t)lid;
        } else if (op == 0x05) {
            if (ctrl_top > 1) {
                uint32_t lid = ctrl[ctrl_top - 1];
                if (frames[lid].kind == 2) {
                    frames[lid].has_else = 1;
                    frames[lid].else_idx = idx;
                    dst->c = lid;
                } else bc->decode_errors++;
            } else bc->decode_errors++;
        } else if (op == 0x0b) {
            if (ctrl_top > 0) {
                uint32_t lid = ctrl[ctrl_top - 1];
                ctrl_top--;
                frames[lid].end_idx = idx;
                if (lid == 0) { func_ended = 1; break; }
            }
        }
    }
    if (!bc->stop_reason)
        bc->stop_reason = bc->truncated ? "instruction_limit" : "complete";
    /* Resolve control targets. */
    for (int lid = 0; lid < nlabels; ++lid) {
        BcWasmFrame *fr = &frames[lid];
        if (fr->kind == 3) {
            fr->start_idx = UINT32_MAX; /* resolved below directly */
        }
    }
    for (size_t i = 0; i < bc->nins; ++i) {
        BcInsn *in = &bc->ins[i];
        if (in->flow == BC_FLOW_SWITCH && in->op == 0x0e) {
            int dflt = in->target;
            in->target = -1;
            if (dflt >= 0) {
                BcWasmFrame *fr = &frames[dflt];
                if (fr->kind == 1) {
                    in->target = (int32_t)BC_TGT_EXIT;
                    if (fr->start_idx < bc->nins) in->target = (int32_t)bc->ins[fr->start_idx].off;
                } else {
                    in->target = (int32_t)BC_TGT_EXIT;
                    if (fr->end_idx != UINT32_MAX && fr->end_idx + 1 < bc->nins)
                        in->target = (int32_t)bc->ins[fr->end_idx + 1].off;
                }
            }
            for (uint16_t k = 0; k < in->sw_n; ++k) {
                uint32_t si = in->sw_off + k;
                if (si >= bc->nsw) break;
                int lid = bc->sw[si].target;
                int32_t tgt = -1;
                if (lid >= 0) {
                    BcWasmFrame *fr = &frames[lid];
                    if (fr->kind == 1) {
                        tgt = (int32_t)BC_TGT_EXIT;
                        if (fr->start_idx < bc->nins) tgt = (int32_t)bc->ins[fr->start_idx].off;
                    } else {
                        tgt = (int32_t)BC_TGT_EXIT;
                        if (fr->end_idx != UINT32_MAX && fr->end_idx + 1 < bc->nins)
                            tgt = (int32_t)bc->ins[fr->end_idx + 1].off;
                    }
                }
                bc->sw[si].target = tgt;
            }
        } else if (in->op == 0x04 && in->flow == BC_FLOW_COND) {
            int lid = (int)in->c;
            int32_t tgt = (int32_t)BC_TGT_EXIT;
            if (lid > 0 && lid < nlabels) {
                BcWasmFrame *fr = &frames[lid];
                if (fr->has_else && fr->else_idx < bc->nins)
                    tgt = (int32_t)bc->ins[fr->else_idx].off;
                else if (fr->end_idx != UINT32_MAX && fr->end_idx + 1 < bc->nins)
                    tgt = (int32_t)bc->ins[fr->end_idx + 1].off;
            }
            in->target = tgt;
        } else if (in->op == 0x05 && in->flow == BC_FLOW_GOTO) {
            int lid = (int)in->c;
            int32_t tgt = (int32_t)BC_TGT_EXIT;
            if (lid > 0 && lid < nlabels) {
                BcWasmFrame *fr = &frames[lid];
                if (fr->end_idx != UINT32_MAX && fr->end_idx + 1 < bc->nins)
                    tgt = (int32_t)bc->ins[fr->end_idx + 1].off;
            }
            in->target = tgt;
        } else if ((in->op == 0x0c || in->op == 0x0d || in->op == 0xd5
                    || in->op == 0xd6) && in->flow != BC_FLOW_NORMAL) {
            int lid = in->target;
            int32_t tgt = -1;
            if (lid >= 0 && lid < nlabels) {
                BcWasmFrame *fr = &frames[lid];
                if (fr->kind == 1) {
                    tgt = (int32_t)BC_TGT_EXIT;
                    if (fr->start_idx < bc->nins) tgt = (int32_t)bc->ins[fr->start_idx].off;
                } else {
                    tgt = (int32_t)BC_TGT_EXIT;
                    if (fr->end_idx != UINT32_MAX && fr->end_idx + 1 < bc->nins)
                        tgt = (int32_t)bc->ins[fr->end_idx + 1].off;
                }
            }
            in->target = tgt;
        }
    }
    (void)func_ended;
    free(frames);
    free(ctrl);
    return 1;
}

static void bc_wasm_format(void *ctx, const BcCode *bc, const BcInsn *in,
                           Buf *mn, Buf *ops)
{
    const BcWasm *w = ctx;
    buf_reset(mn);
    buf_reset(ops);
    if ((in->op & 0xffff0000u) == 0xfc0000u) {
        uint32_t sub = in->op & 0xffffu;
        buf_lit(mn, bc_wasm_fc_name(sub));
        if (sub == 8) {
            buf_lit(ops, "data="); buf_dec(ops, in->a);
            buf_lit(ops, ", mem="); buf_dec(ops, in->b);
        } else if (sub == 9 || sub == 13) {
            buf_lit(ops, "index="); buf_dec(ops, in->a);
        } else if (sub == 10 || sub == 14) {
            buf_lit(ops, "dst="); buf_dec(ops, in->a);
            buf_lit(ops, ", src="); buf_dec(ops, in->b);
        } else if (sub == 11 || sub == 15 || sub == 16 || sub == 17) {
            buf_lit(ops, "index="); buf_dec(ops, in->a);
        } else if (sub == 12) {
            buf_lit(ops, "elem="); buf_dec(ops, in->a);
            buf_lit(ops, ", table="); buf_dec(ops, in->b);
        }
        return;
    }
    if (in->op > 0xc4 || !bc_wasm_ops[in->op].mn) {
        buf_lit(mn, "unknown");
        return;
    }
    const BcWasmOp *wo = &bc_wasm_ops[in->op];
    buf_lit(mn, wo->mn);
    switch (wo->kind) {
    case WK_NONE: break;
    case WK_BLOCKTYPE:
        if (in->a == 0x40) buf_lit(ops, "empty");
        else if (in->a == 0x100) {
            buf_lit(ops, "type["); buf_dec(ops, in->b); buf_ch(ops, ']');
        } else buf_lit(ops, bc_wasm_valtype_name((uint8_t)in->a));
        break;
    case WK_LABEL:
        if (in->target == BC_TGT_EXIT) buf_lit(ops, "exit");
        else bc_append_label(ops, in->target);
        break;
    case WK_BRTABLE: {
        if (in->target == BC_TGT_EXIT) buf_lit(ops, "default exit");
        else { buf_lit(ops, "default "); bc_append_label(ops, in->target); }
        buf_lit(ops, ", cases=");
        buf_dec(ops, in->sw_n);
        uint16_t cap = in->sw_n < 8 ? in->sw_n : 8;
        for (uint16_t k = 0; k < cap; ++k) {
            uint32_t si = in->sw_off + k;
            if (si >= bc->nsw) break;
            buf_lit(ops, ", ");
            buf_dec(ops, (uint64_t)k);
            buf_ch(ops, ':');
            if (bc->sw[si].target == BC_TGT_EXIT) buf_lit(ops, "exit");
            else bc_append_label(ops, bc->sw[si].target);
        }
        if (in->sw_n > cap) {
            buf_lit(ops, ", ... (");
            buf_dec(ops, in->sw_n);
            buf_lit(ops, " cases)");
        }
        break;
    }
    case WK_FUNC: {
        Buf fn = {0};
        bc_wasm_func_display(w, in->a, &fn);
        buf_put(ops, fn.data ? fn.data : (const uint8_t *)"", fn.len);
        free(fn.data);
        break;
    }
    case WK_TYPE_TABLE:
        buf_lit(ops, "type["); buf_dec(ops, in->a);
        buf_lit(ops, "], table["); buf_dec(ops, in->b); buf_ch(ops, ']');
        break;
    case WK_TYPEIDX:
        buf_lit(ops, "type["); buf_dec(ops, in->a); buf_ch(ops, ']');
        break;
    case WK_LOCAL: buf_lit(ops, "local "); buf_dec(ops, in->a); break;
    case WK_GLOBAL: buf_lit(ops, "global "); buf_dec(ops, in->a); break;
    case WK_TABLE: buf_lit(ops, "table "); buf_dec(ops, in->a); break;
    case WK_MEMIDX: buf_lit(ops, "memory "); buf_dec(ops, in->a); break;
    case WK_MEMARG: {
        buf_lit(ops, "offset=0x");
        buf_i64(ops, in->imm);
        buf_lit(ops, ", align=");
        uint32_t al = in->a <= 12 ? (1u << in->a) : in->a;
        buf_dec(ops, al);
        break;
    }
    case WK_I32: case WK_I64:
        buf_i64(ops, in->imm);
        break;
    case WK_F32:
        buf_hex(ops, in->a);
        break;
    case WK_F64:
        buf_hex(ops, (uint64_t)in->imm);
        break;
    case WK_REFNULL:
        if (in->a == 0x100) {
            buf_lit(ops, "type["); buf_dec(ops, in->b); buf_ch(ops, ']');
        } else buf_lit(ops, bc_wasm_valtype_name((uint8_t)in->a));
        break;
    case WK_REFFUNC: {
        Buf fn = {0};
        bc_wasm_func_display(w, in->a, &fn);
        buf_put(ops, fn.data ? fn.data : (const uint8_t *)"", fn.len);
        free(fn.data);
        break;
    }
    case WK_SELECTT:
        buf_lit(ops, "types="); buf_dec(ops, in->a);
        break;
    default: break;
    }
}

/* WASM pseudocode */
typedef struct {
    Buf b;
    uint8_t is_call;
} BcWasmSlot;

static void bc_wasm_push(BcWasmSlot *st, int *sp, const uint8_t *text, size_t len, int is_call)
{
    if (*sp >= 64) *sp = 0;
    BcWasmSlot *s = &st[*sp];
    buf_reset(&s->b);
    buf_put(&s->b, text, len);
    bc_expr_clamp(&s->b);
    s->is_call = (uint8_t)(is_call != 0);
    (*sp)++;
}

static void bc_wasm_push_lit(BcWasmSlot *st, int *sp, const char *text, int is_call)
{
    bc_wasm_push(st, sp, (const uint8_t *)text, strlen(text), is_call);
}

static void bc_wasm_push_copy(BcWasmSlot *st, int *sp, const Buf *b, int is_call)
{
    bc_wasm_push(st, sp, b->data ? b->data : (const uint8_t *)"", b->len, is_call);
}

static void bc_wasm_pop_copy(BcWasmSlot *st, int *sp, Buf *out, uint8_t *is_call)
{
    buf_reset(out);
    if (*sp <= 0) {
        buf_lit(out, "unknown");
        if (is_call) *is_call = 0;
        return;
    }
    BcWasmSlot *s = &st[--(*sp)];
    buf_put(out, s->b.data ? s->b.data : (const uint8_t *)"", s->b.len);
    if (is_call) *is_call = s->is_call;
}

static void bc_wasm_flush_calls(BcWasmSlot *st, int *sp, BcLineWriter *lw, uint32_t off)
{
    for (int k = 0; k < *sp && !lw->truncated; ++k) {
        if (!st[k].is_call) continue;
        Buf line = {0};
        buf_put(&line, st[k].b.data ? st[k].b.data : (const uint8_t *)"", st[k].b.len);
        buf_ch(&line, ';');
        bc_lw_line(lw, off, line.data ? line.data : (const uint8_t *)"", line.len);
        free(line.data);
    }
    *sp = 0;
}

static const char *bc_wasm_load_type(uint8_t op)
{
    switch (op) {
    case 0x28: return "int32_t";
    case 0x29: return "int64_t";
    case 0x2a: return "float";
    case 0x2b: return "double";
    case 0x2c: case 0x30: return "int8_t";
    case 0x2d: case 0x31: return "uint8_t";
    case 0x2e: case 0x32: case 0x34: return "int16_t";
    case 0x2f: case 0x33: return "uint16_t";
    case 0x35: return "uint32_t";
    default: return "uint8_t";
    }
}

static const char *bc_wasm_store_type(uint8_t op)
{
    switch (op) {
    case 0x36: return "int32_t";
    case 0x37: return "int64_t";
    case 0x38: return "float";
    case 0x39: return "double";
    case 0x3a: return "int8_t";
    case 0x3b: return "int16_t";
    case 0x3c: return "int8_t";
    case 0x3d: return "int16_t";
    case 0x3e: return "int32_t";
    default: return "int32_t";
    }
}

static int bc_wasm_is_unary_num(uint8_t op)
{
    return op == 0x45 || op == 0x50 || (op >= 0x67 && op <= 0x69)
        || (op >= 0x79 && op <= 0x7b) || (op >= 0x8b && op <= 0x91)
        || (op >= 0x99 && op <= 0x9f) || (op >= 0xa7 && op <= 0xc4);
}

static const char *bc_wasm_binop(uint8_t op)
{
    switch (op) {
    case 0x6a: case 0x7c: case 0x92: case 0xa0: return " + ";
    case 0x6b: case 0x7d: case 0x93: case 0xa1: return " - ";
    case 0x6c: case 0x7e: case 0x94: case 0xa2: return " * ";
    case 0x71: case 0x83: return " & ";
    case 0x72: case 0x84: return " | ";
    case 0x73: case 0x85: return " ^ ";
    default: return NULL;
    }
}

static const char *bc_wasm_cmpop(uint8_t op)
{
    switch (op) {
    case 0x46: case 0x51: case 0x5b: case 0x61: return " == ";
    case 0x47: case 0x52: case 0x5c: case 0x62: return " != ";
    case 0x48: case 0x49: case 0x53: case 0x54: case 0x5d: case 0x63: return " < ";
    case 0x4a: case 0x4b: case 0x55: case 0x56: case 0x5e: case 0x64: return " > ";
    case 0x4c: case 0x4d: case 0x57: case 0x58: case 0x5f: case 0x65: return " <= ";
    case 0x4e: case 0x4f: case 0x59: case 0x5a: case 0x60: case 0x66: return " >= ";
    default: return NULL;
    }
}

static void bc_wasm_pseudo(void *ctx, const BcCode *bc, const BcCfg *cfg,
                           BcLineWriter *lw)
{
    const BcWasm *w = ctx;
    BcWasmSlot stack[64];
    memset(stack, 0, sizeof stack);
    Buf line = {0}, tmp = {0}, a = {0}, b = {0}, c = {0}, args = {0};
    for (size_t bi = 0; bi < cfg->nblocks && !lw->truncated; ++bi) {
        const BcBlock *blk = &cfg->blocks[bi];
        int sp = 0;
        for (int k = 0; k < 64; ++k) { buf_reset(&stack[k].b); stack[k].is_call = 0; }
        const BcInsn *first = &bc->ins[blk->start];
        if (cfg->labeled[bi]) {
            buf_reset(&line);
            bc_append_label(&line, (int32_t)first->off);
            buf_ch(&line, ':');
            bc_lw_line(lw, first->off, line.data, line.len);
            if (lw->truncated) break;
        }
        for (uint32_t ii = blk->start; ii <= blk->end && !lw->truncated; ++ii) {
            const BcInsn *in = &bc->ins[ii];
            uint32_t off = in->off;
            uint32_t op = in->op;
            if ((op & 0xffff0000u) == 0xfc0000u) {
                uint32_t sub = op & 0xffffu;
                if (sub <= 7) {
                    uint8_t ic = 0;
                    bc_wasm_pop_copy(stack, &sp, &a, &ic);
                    buf_reset(&line);
                    buf_lit(&line, bc_wasm_fc_name(sub));
                    buf_ch(&line, '('); buf_put(&line, a.data, a.len); buf_lit(&line, ");");
                    bc_lw_line(lw, off, line.data, line.len);
                } else {
                    buf_reset(&line);
                    buf_lit(&line, bc_wasm_fc_name(sub));
                    buf_ch(&line, '(');
                    if (sub == 8 || sub == 10 || sub == 11 || sub == 12 || sub == 14) {
                        uint8_t ic = 0;
                        for (int k = 0; k < 3; ++k) {
                            bc_wasm_pop_copy(stack, &sp, &a, &ic);
                            if (k) buf_lit(&line, ", ");
                            buf_put(&line, a.data, a.len);
                        }
                    } else if (sub == 9 || sub == 13 || sub == 15 || sub == 16 || sub == 17) {
                        uint8_t ic = 0;
                        bc_wasm_pop_copy(stack, &sp, &a, &ic);
                        buf_put(&line, a.data, a.len);
                    }
                    buf_lit(&line, ");");
                    bc_lw_line(lw, off, line.data, line.len);
                }
                continue;
            }
            const BcWasmOp *wo = op <= 0xc4 ? &bc_wasm_ops[op] : NULL;
            if (!wo || !wo->mn) continue;
            switch (op) {
            case 0x00:
                bc_wasm_flush_calls(stack, &sp, lw, off);
                bc_lw_lit(lw, off, "unreachable;");
                break;
            case 0x01: break;
            case 0x02: case 0x03: break;
            case 0x04: {
                uint8_t ic = 0;
                bc_wasm_pop_copy(stack, &sp, &a, &ic);
                buf_reset(&line);
                if (in->target == BC_TGT_EXIT) {
                    buf_lit(&line, "if (!("); buf_put(&line, a.data, a.len);
                    buf_lit(&line, ")) return;");
                } else {
                    buf_lit(&line, "if (!("); buf_put(&line, a.data, a.len);
                    buf_lit(&line, ")) goto "); bc_append_label(&line, in->target);
                    buf_ch(&line, ';');
                }
                bc_lw_line(lw, off, line.data, line.len);
                break;
            }
            case 0x05:
                buf_reset(&line);
                if (in->target == BC_TGT_EXIT) buf_lit(&line, "return;");
                else {
                    buf_lit(&line, "goto ");
                    bc_append_label(&line, in->target);
                    buf_ch(&line, ';');
                }
                bc_lw_line(lw, off, line.data, line.len);
                break;
            case 0x0b:
                if (ii + 1 == bc->nins && !lw->truncated) {
                    if (sp > 0) {
                        uint8_t ic = 0;
                        bc_wasm_pop_copy(stack, &sp, &a, &ic);
                        buf_reset(&line);
                        buf_lit(&line, "return ");
                        buf_put(&line, a.data, a.len);
                        buf_ch(&line, ';');
                        bc_lw_line(lw, off, line.data, line.len);
                    } else {
                        bc_lw_lit(lw, off, "return;");
                    }
                }
                break;
            case 0x0c:
                bc_wasm_flush_calls(stack, &sp, lw, off);
                buf_reset(&line);
                if (in->target == BC_TGT_EXIT) buf_lit(&line, "return;");
                else {
                    buf_lit(&line, "goto "); bc_append_label(&line, in->target);
                    buf_ch(&line, ';');
                }
                bc_lw_line(lw, off, line.data, line.len);
                break;
            case 0x0d: {
                uint8_t ic = 0;
                bc_wasm_pop_copy(stack, &sp, &a, &ic);
                buf_reset(&line);
                if (in->target == BC_TGT_EXIT) {
                    buf_lit(&line, "if ("); buf_put(&line, a.data, a.len);
                    buf_lit(&line, ") return;");
                } else {
                    buf_lit(&line, "if ("); buf_put(&line, a.data, a.len);
                    buf_lit(&line, ") goto "); bc_append_label(&line, in->target);
                    buf_ch(&line, ';');
                }
                bc_lw_line(lw, off, line.data, line.len);
                break;
            }
            case 0x0e: {
                uint8_t ic = 0;
                bc_wasm_pop_copy(stack, &sp, &a, &ic);
                buf_reset(&line);
                buf_lit(&line, "switch ("); buf_put(&line, a.data, a.len); buf_lit(&line, ") {");
                bc_lw_line(lw, off, line.data, line.len);
                for (uint16_t k = 0; k < in->sw_n && !lw->truncated; ++k) {
                    uint32_t si = in->sw_off + k;
                    if (si >= bc->nsw) break;
                    buf_reset(&line);
                    buf_lit(&line, "case "); buf_dec(&line, k);
                    if (bc->sw[si].target == BC_TGT_EXIT) buf_lit(&line, ": return;");
                    else {
                        buf_lit(&line, ": goto ");
                        bc_append_label(&line, bc->sw[si].target);
                        buf_ch(&line, ';');
                    }
                    bc_lw_line(lw, off, line.data, line.len);
                }
                if (!lw->truncated) {
                    buf_reset(&line);
                    if (in->target == BC_TGT_EXIT) buf_lit(&line, "default: return;");
                    else {
                        buf_lit(&line, "default: goto ");
                        bc_append_label(&line, in->target);
                        buf_ch(&line, ';');
                    }
                    bc_lw_line(lw, off, line.data, line.len);
                    bc_lw_lit(lw, off, "}");
                }
                break;
            }
            case 0x0f: {
                bc_wasm_flush_calls(stack, &sp, lw, off);
                int64_t tix = bc_wasm_func_type(w, 0);
                (void)tix;
                /* Result count is not directly attached to the instruction;
                   use expression stack presence for a return value. */
                if (sp > 0) {
                    uint8_t ic = 0;
                    bc_wasm_pop_copy(stack, &sp, &a, &ic);
                    buf_reset(&line);
                    buf_lit(&line, "return "); buf_put(&line, a.data, a.len); buf_ch(&line, ';');
                } else buf_reset(&line), buf_lit(&line, "return;");
                bc_lw_line(lw, off, line.data, line.len);
                break;
            }
            case 0x10: case 0x12: {
                bc_wasm_flush_calls(stack, &sp, lw, off);
                int64_t tix = bc_wasm_func_type(w, in->a);
                int np = (tix >= 0 && (uint32_t)tix < w->ntypes) ? (int)w->types[tix].nparams : 0;
                int nr = (tix >= 0 && (uint32_t)tix < w->ntypes) ? (int)w->types[tix].nresults : 0;
                buf_reset(&args);
                if (np > 32) {
                    for (int k = 0; k < np; ++k) { uint8_t ic = 0; bc_wasm_pop_copy(stack, &sp, &tmp, &ic); }
                    buf_lit(&args, "...");
                } else {
                    Buf parts[32];
                    memset(parts, 0, sizeof parts);
                    for (int k = np - 1; k >= 0; --k) {
                        uint8_t ic = 0;
                        bc_wasm_pop_copy(stack, &sp, &parts[k], &ic);
                    }
                    for (int k = 0; k < np; ++k) {
                        if (k) buf_lit(&args, ", ");
                        buf_put(&args, parts[k].data ? parts[k].data : (const uint8_t *)"",
                                parts[k].len);
                    }
                    for (int k = 0; k < np; ++k) free(parts[k].data);
                }
                buf_reset(&tmp);
                bc_wasm_func_name(w, in->a, &tmp);
                buf_reset(&line);
                if (op == 0x12) buf_lit(&line, "return ");
                buf_put(&line, tmp.data ? tmp.data : (const uint8_t *)"", tmp.len);
                buf_ch(&line, '(');
                buf_put(&line, args.data ? args.data : (const uint8_t *)"", args.len);
                buf_ch(&line, ')');
                if (op == 0x12) {
                    buf_ch(&line, ';');
                    bc_lw_line(lw, off, line.data, line.len);
                } else if (nr == 0) {
                    buf_ch(&line, ';');
                    bc_lw_line(lw, off, line.data, line.len);
                } else {
                    bc_wasm_push(stack, &sp, line.data, line.len, 1);
                }
                break;
            }
            case 0x11: case 0x13: {
                int64_t tix = (int64_t)in->a;
                int np = (tix >= 0 && (uint32_t)tix < w->ntypes) ? (int)w->types[tix].nparams : 0;
                int nr = (tix >= 0 && (uint32_t)tix < w->ntypes) ? (int)w->types[tix].nresults : 0;
                uint8_t ic = 0;
                bc_wasm_pop_copy(stack, &sp, &c, &ic);
                buf_reset(&args);
                Buf parts[32];
                if (np > 32) np = 32;
                memset(parts, 0, sizeof parts);
                for (int k = np - 1; k >= 0; --k) bc_wasm_pop_copy(stack, &sp, &parts[k], &ic);
                for (int k = 0; k < np; ++k) {
                    if (k) buf_lit(&args, ", ");
                    buf_put(&args, parts[k].data ? parts[k].data : (const uint8_t *)"",
                            parts[k].len);
                }
                for (int k = 0; k < np; ++k) free(parts[k].data);
                buf_reset(&line);
                if (op == 0x13) buf_lit(&line, "return ");
                buf_lit(&line, "call_indirect["); buf_dec(&line, in->a);
                buf_lit(&line, "]("); buf_put(&line, args.data, args.len);
                buf_lit(&line, ", index="); buf_put(&line, c.data, c.len);
                buf_ch(&line, ')');
                if (op == 0x13 || nr == 0) { buf_ch(&line, ';'); bc_lw_line(lw, off, line.data, line.len); }
                else bc_wasm_push(stack, &sp, line.data, line.len, 1);
                break;
            }
            case 0x1a: {
                uint8_t ic = 0;
                bc_wasm_pop_copy(stack, &sp, &a, &ic);
                if (ic) {
                    buf_reset(&line); buf_put(&line, a.data, a.len); buf_ch(&line, ';');
                    bc_lw_line(lw, off, line.data, line.len);
                }
                break;
            }
            case 0x1b: case 0x1c: {
                uint8_t ic = 0;
                bc_wasm_pop_copy(stack, &sp, &c, &ic);
                bc_wasm_pop_copy(stack, &sp, &b, &ic);
                bc_wasm_pop_copy(stack, &sp, &a, &ic);
                buf_reset(&line);
                buf_ch(&line, '('); buf_put(&line, c.data, c.len);
                buf_lit(&line, " ? "); buf_put(&line, a.data, a.len);
                buf_lit(&line, " : "); buf_put(&line, b.data, b.len);
                buf_ch(&line, ')');
                bc_expr_clamp(&line);
                bc_wasm_push_copy(stack, &sp, &line, ic);
                break;
            }
            case 0x20: {
                buf_reset(&line);
                buf_lit(&line, "local"); buf_dec(&line, in->a);
                bc_wasm_push_copy(stack, &sp, &line, 0);
                break;
            }
            case 0x21: case 0x22: {
                uint8_t ic = 0;
                bc_wasm_pop_copy(stack, &sp, &a, &ic);
                buf_reset(&line);
                buf_lit(&line, "local"); buf_dec(&line, in->a);
                buf_lit(&line, " = "); buf_put(&line, a.data, a.len); buf_ch(&line, ';');
                bc_lw_line(lw, off, line.data, line.len);
                if (op == 0x22) {
                    buf_reset(&line);
                    buf_lit(&line, "local"); buf_dec(&line, in->a);
                    bc_wasm_push_copy(stack, &sp, &line, 0);
                }
                break;
            }
            case 0x23: {
                buf_reset(&line); buf_lit(&line, "global"); buf_dec(&line, in->a);
                bc_wasm_push_copy(stack, &sp, &line, 0);
                break;
            }
            case 0x24: {
                uint8_t ic = 0;
                bc_wasm_pop_copy(stack, &sp, &a, &ic);
                buf_reset(&line); buf_lit(&line, "global"); buf_dec(&line, in->a);
                buf_lit(&line, " = "); buf_put(&line, a.data, a.len); buf_ch(&line, ';');
                bc_lw_line(lw, off, line.data, line.len);
                break;
            }
            case 0x25: {
                uint8_t ic = 0;
                bc_wasm_pop_copy(stack, &sp, &a, &ic);
                buf_reset(&line);
                buf_lit(&line, "table"); buf_dec(&line, in->a);
                buf_ch(&line, '['); buf_put(&line, a.data, a.len); buf_ch(&line, ']');
                bc_wasm_push_copy(stack, &sp, &line, 0);
                break;
            }
            case 0x26: {
                uint8_t ic = 0;
                bc_wasm_pop_copy(stack, &sp, &b, &ic);
                bc_wasm_pop_copy(stack, &sp, &a, &ic);
                buf_reset(&line);
                buf_lit(&line, "table"); buf_dec(&line, in->a);
                buf_ch(&line, '['); buf_put(&line, a.data, a.len);
                buf_lit(&line, "] = "); buf_put(&line, b.data, b.len);
                buf_ch(&line, ';');
                bc_lw_line(lw, off, line.data, line.len);
                break;
            }
            case 0x28: case 0x29: case 0x2a: case 0x2b: case 0x2c: case 0x2d:
            case 0x2e: case 0x2f: case 0x30: case 0x31: case 0x32: case 0x33:
            case 0x34: case 0x35: {
                uint8_t ic = 0;
                bc_wasm_pop_copy(stack, &sp, &a, &ic);
                buf_reset(&line);
                buf_lit(&line, "*("); buf_lit(&line, bc_wasm_load_type((uint8_t)op));
                buf_lit(&line, "*)("); buf_put(&line, a.data, a.len);
                if (in->imm) {
                    buf_lit(&line, " + 0x"); buf_i64(&line, in->imm);
                }
                buf_ch(&line, ')');
                bc_expr_clamp(&line);
                bc_wasm_push_copy(stack, &sp, &line, 0);
                break;
            }
            case 0x36: case 0x37: case 0x38: case 0x39: case 0x3a: case 0x3b:
            case 0x3c: case 0x3d: case 0x3e: {
                uint8_t ic = 0;
                bc_wasm_pop_copy(stack, &sp, &b, &ic);
                bc_wasm_pop_copy(stack, &sp, &a, &ic);
                buf_reset(&line);
                buf_lit(&line, "*("); buf_lit(&line, bc_wasm_store_type((uint8_t)op));
                buf_lit(&line, "*)("); buf_put(&line, a.data, a.len);
                if (in->imm) { buf_lit(&line, " + 0x"); buf_i64(&line, in->imm); }
                buf_lit(&line, ") = "); buf_put(&line, b.data, b.len); buf_ch(&line, ';');
                bc_lw_line(lw, off, line.data, line.len);
                break;
            }
            case 0x3f:
                bc_wasm_push_lit(stack, &sp, "memory_size", 0);
                break;
            case 0x40: {
                uint8_t ic = 0;
                bc_wasm_pop_copy(stack, &sp, &a, &ic);
                buf_reset(&line);
                buf_lit(&line, "memory_grow("); buf_put(&line, a.data, a.len); buf_ch(&line, ')');
                bc_wasm_push_copy(stack, &sp, &line, 0);
                break;
            }
            case 0x41: case 0x42: {
                buf_reset(&line); buf_i64(&line, in->imm);
                if (op == 0x42) buf_ch(&line, 'L');
                bc_wasm_push_copy(stack, &sp, &line, 0);
                break;
            }
            case 0x43: case 0x44: {
                buf_reset(&line); buf_hex(&line, op == 0x43 ? in->a : (uint64_t)in->imm);
                bc_wasm_push_copy(stack, &sp, &line, 0);
                break;
            }
            case 0xd0:
                bc_wasm_push_lit(stack, &sp, "null", 0);
                break;
            case 0xd1: {
                uint8_t ic = 0;
                bc_wasm_pop_copy(stack, &sp, &a, &ic);
                buf_reset(&line);
                buf_ch(&line, '('); buf_put(&line, a.data, a.len); buf_lit(&line, " == null)");
                bc_wasm_push_copy(stack, &sp, &line, 0);
                break;
            }
            case 0xd2: {
                buf_reset(&line);
                buf_ch(&line, '&'); bc_wasm_func_display(w, in->a, &line);
                /* func_display reset line above so rebuild cleanly */
                buf_reset(&line); buf_ch(&line, '&');
                Buf fn = {0}; bc_wasm_func_display(w, in->a, &fn);
                buf_put(&line, fn.data ? fn.data : (const uint8_t *)"", fn.len);
                free(fn.data);
                bc_wasm_push_copy(stack, &sp, &line, 0);
                break;
            }
            case 0xd3: {
                uint8_t ic = 0;
                bc_wasm_pop_copy(stack, &sp, &b, &ic);
                bc_wasm_pop_copy(stack, &sp, &a, &ic);
                buf_reset(&line);
                buf_ch(&line, '('); buf_put(&line, a.data, a.len); buf_lit(&line, " == ");
                buf_put(&line, b.data, b.len); buf_ch(&line, ')');
                bc_wasm_push_copy(stack, &sp, &line, 0);
                break;
            }
            case 0xd4: {
                uint8_t ic = 0;
                bc_wasm_pop_copy(stack, &sp, &a, &ic);
                bc_wasm_push_copy(stack, &sp, &a, ic);
                break;
            }
            default: {
                if (op >= 0x45 && op <= 0xc4) {
                    const char *cmp = bc_wasm_cmpop((uint8_t)op);
                    if (op == 0x45 || op == 0x50) {
                        uint8_t ic = 0;
                        bc_wasm_pop_copy(stack, &sp, &a, &ic);
                        buf_reset(&line);
                        buf_ch(&line, '('); buf_put(&line, a.data, a.len);
                        buf_lit(&line, " == 0)");
                        bc_wasm_push_copy(stack, &sp, &line, 0);
                    } else if (cmp) {
                        uint8_t ic = 0;
                        bc_wasm_pop_copy(stack, &sp, &b, &ic);
                        bc_wasm_pop_copy(stack, &sp, &a, &ic);
                        buf_reset(&line);
                        buf_ch(&line, '('); buf_put(&line, a.data, a.len);
                        buf_lit(&line, cmp); buf_put(&line, b.data, b.len); buf_ch(&line, ')');
                        bc_wasm_push_copy(stack, &sp, &line, 0);
                    } else if (bc_wasm_is_unary_num((uint8_t)op)) {
                        uint8_t ic = 0;
                        bc_wasm_pop_copy(stack, &sp, &a, &ic);
                        buf_reset(&line);
                        buf_lit(&line, wo->mn); buf_ch(&line, '(');
                        buf_put(&line, a.data, a.len); buf_ch(&line, ')');
                        bc_wasm_push_copy(stack, &sp, &line, 0);
                    } else {
                        const char *bo = bc_wasm_binop((uint8_t)op);
                        uint8_t ic = 0;
                        bc_wasm_pop_copy(stack, &sp, &b, &ic);
                        bc_wasm_pop_copy(stack, &sp, &a, &ic);
                        buf_reset(&line);
                        if (bo) {
                            buf_ch(&line, '('); buf_put(&line, a.data, a.len);
                            buf_lit(&line, bo); buf_put(&line, b.data, b.len); buf_ch(&line, ')');
                        } else {
                            buf_lit(&line, wo->mn); buf_ch(&line, '(');
                            buf_put(&line, a.data, a.len); buf_lit(&line, ", ");
                            buf_put(&line, b.data, b.len); buf_ch(&line, ')');
                        }
                        bc_wasm_push_copy(stack, &sp, &line, 0);
                    }
                } else {
                    buf_reset(&line);
                    buf_lit(&line, "/* unsupported: ");
                    buf_lit(&line, wo->mn ? wo->mn : "unknown");
                    buf_lit(&line, " */");
                    bc_lw_line(lw, off, line.data, line.len);
                    bc_wasm_flush_calls(stack, &sp, lw, off);
                }
                break;
            }
            }
        }
        if (!lw->truncated)
            bc_wasm_flush_calls(stack, &sp, lw, bc->ins[blk->end].off);
    }
    free(line.data); free(tmp.data); free(a.data); free(b.data); free(c.data); free(args.data);
    for (int k = 0; k < 64; ++k) free(stack[k].b.data);
}

static void bc_wasm_emit_func(Buf *out, const BcWasm *w, uint32_t fidx)
{
    buf_ch(out, '{');
    int xf = 1;
    buf_dec_field(out, "index", fidx, &xf);
    Buf nm = {0}, sig = {0};
    bc_wasm_func_name(w, fidx, &nm);
    int64_t tix = bc_wasm_func_type(w, fidx);
    if (tix >= 0) bc_wasm_type_text(w, (uint32_t)tix, &sig);
    buf_str_field(out, "name", nm.data ? nm.data : (const uint8_t *)"", nm.len, &xf);
    buf_str_field(out, "signature", sig.data ? sig.data : (const uint8_t *)"", sig.len, &xf);
    if (tix >= 0) buf_dec_field(out, "type_index", (uint64_t)tix, &xf);
    buf_bool_field(out, "imported", fidx < w->imported_total, &xf);
    if (fidx < w->imported_total) {
        if (fidx < w->nimports) {
            buf_str_field(out, "module", w->imports[fidx].module,
                          w->imports[fidx].module_len, &xf);
        }
        buf_bool_field(out, "has_code", 0, &xf);
    } else {
        uint64_t di = (uint64_t)fidx - w->imported_total;
        if (di < w->nbodies) {
            const BcWasmBody *b = &w->bodies[di];
            buf_bool_field(out, "has_code", 1, &xf);
            buf_hex_field(out, "body_offset", b->body_offset, &xf);
            buf_hex_field(out, "body_size", b->body_size, &xf);
            buf_hex_field(out, "code_offset", b->insn_offset, &xf);
            buf_hex_field(out, "code_size", b->insn_size, &xf);
            buf_dec_field(out, "locals", b->locals, &xf);
        } else {
            buf_bool_field(out, "has_code", 0, &xf);
        }
    }
    buf_ch(out, '}');
    free(nm.data); free(sig.data);
}

static int bc_wasm_list(Buf *out, const uint8_t *map, size_t sz, uint64_t cursor,
                        uint64_t limit, const uint8_t *filter, size_t filter_len)
{
    BcWasm w;
    if (!bc_wasm_parse(map, sz, &w)) {
        bc_wasm_free(&w);
        return AN_ERR_FORMAT;
    }
    if (limit == 0) limit = 64;
    if (limit > 512) limit = 512;
    uint64_t total = (uint64_t)w.imported_total + (uint64_t)w.defined_total;
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_hex_field(out, "size", sz, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, "WebAssembly", 11);
    buf_dec_field(out, "version", 1, &f);
    buf_key(out, "items", &f);
    buf_ch(out, '[');
    uint64_t emitted = 0, more = 0, next_cursor = 0;
    for (uint64_t i = cursor; i < total; ++i) {
        Buf nm = {0}, sig = {0};
        bc_wasm_func_name(&w, (uint32_t)i, &nm);
        int64_t tix = bc_wasm_func_type(&w, (uint32_t)i);
        if (tix >= 0) bc_wasm_type_text(&w, (uint32_t)tix, &sig);
        int match = bc_filter_match(nm.data, nm.len, filter, filter_len)
                 || bc_filter_match(sig.data, sig.len, filter, filter_len);
        free(nm.data); free(sig.data);
        if (!match) continue;
        if (emitted >= limit) {
            more = 1;
            next_cursor = i;
            break;
        }
        if (emitted) buf_ch(out, ',');
        bc_wasm_emit_func(out, &w, (uint32_t)i);
        emitted++;
    }
    buf_ch(out, ']');
    buf_dec_field(out, "functions_offset", cursor, &f);
    buf_dec_field(out, "functions_emitted", emitted, &f);
    buf_dec_field(out, "functions_total", total, &f);
    buf_dec_field(out, "imported_functions", w.imported_total, &f);
    buf_dec_field(out, "defined_functions", w.defined_total, &f);
    buf_bool_field(out, "has_start", w.have_start, &f);
    if (w.have_start) buf_dec_field(out, "start_function", w.start_func, &f);
    buf_bool_field(out, "functions_truncated", w.truncated || more, &f);
    if (more) buf_dec_field(out, "next_cursor", next_cursor, &f);
    buf_key(out, "stop_reason", &f);
    buf_json_cstr(out, more ? "page_limit" : "end", more ? 10 : 3);
    buf_ch(out, '}');
    bc_wasm_free(&w);
    return AN_OK;
}

static int bc_wasm_match_name(const BcWasm *w, uint32_t fidx,
                              const uint8_t *sel, size_t sel_len, int *exact)
{
    *exact = 0;
    Buf nm = {0};
    bc_wasm_func_name(w, fidx, &nm);
    int m = 0;
    if (nm.len == sel_len && sel_len && memcmp(nm.data, sel, sel_len) == 0) {
        *exact = 1; m = 1;
    } else if (sel_len && sel[0] == '$' && nm.len + 1 == sel_len
               && memcmp(nm.data, sel + 1, nm.len) == 0) {
        *exact = 1; m = 1;
    } else if (bc_filter_match(nm.data, nm.len, sel, sel_len)) {
        m = 1;
    }
    free(nm.data);
    return m;
}

static int bc_wasm_detail(Buf *out, const uint8_t *map, size_t sz, uint64_t cursor,
                          uint64_t limit, uint64_t line_limit,
                          const uint8_t *selector, size_t selector_len)
{
    BcWasm w;
    if (!bc_wasm_parse(map, sz, &w)) {
        bc_wasm_free(&w);
        return AN_ERR_FORMAT;
    }
    uint64_t total = (uint64_t)w.imported_total + (uint64_t)w.defined_total;
    uint64_t target = UINT64_MAX;
    uint64_t sel_index = 0;
    if (bc_selector_index(selector, selector_len, &sel_index)) {
        if (sel_index < total) target = sel_index;
    } else {
        uint64_t first_sub = UINT64_MAX;
        for (uint64_t i = 0; i < total; ++i) {
            int exact = 0;
            if (!bc_wasm_match_name(&w, (uint32_t)i, selector, selector_len, &exact))
                continue;
            if (exact) { target = i; break; }
            if (first_sub == UINT64_MAX) first_sub = i;
        }
        if (target == UINT64_MAX) target = first_sub;
    }
    if (target == UINT64_MAX) {
        bc_wasm_free(&w);
        return AN_ERR_NOT_FOUND;
    }
    if (target < w.imported_total || (target - w.imported_total) >= w.nbodies) {
        buf_ch(out, '{');
        int f = 1;
        buf_dec_field(out, "schema_version", 1, &f);
        buf_hex_field(out, "size", sz, &f);
        buf_key(out, "format", &f);
        buf_json_cstr(out, "WebAssembly", 11);
        buf_dec_field(out, "version", 1, &f);
        buf_key(out, "method", &f);
        bc_wasm_emit_func(out, &w, (uint32_t)target);
        buf_bool_field(out, "has_code", 0, &f);
        buf_dec_field(out, "instructions_total", 0, &f);
        buf_dec_field(out, "instructions_emitted", 0, &f);
        buf_key(out, "instructions", &f);
        buf_lit(out, "[]");
        buf_dec_field(out, "blocks_total", 0, &f);
        buf_key(out, "blocks", &f);
        buf_lit(out, "[]");
        buf_key(out, "lines", &f);
        buf_lit(out, "[]");
        buf_dec_field(out, "lines_emitted", 0, &f);
        buf_key(out, "stop_reason", &f);
        const char *sr = target < w.imported_total ? "imported" : "no_code";
        buf_json_cstr(out, sr, strlen(sr));
        buf_ch(out, '}');
        bc_wasm_free(&w);
        return AN_OK;
    }
    const BcWasmBody *body = &w.bodies[target - w.imported_total];
    if (cursor > BC_MAX_INSNS) {
        bc_wasm_free(&w);
        return AN_ERR_CURSOR;
    }
    BcCode bc;
    int rc = bc_wasm_decode(&w, body->insn_offset, body->insn_size, &bc);
    if (!rc) {
        if (bc.stop_reason && strcmp(bc.stop_reason, "code_limit") == 0) {
            /* emit metadata with truncated decode */
        } else {
            bc_code_free(&bc);
            bc_wasm_free(&w);
            return AN_ERR_FORMAT;
        }
    }
    BcCfg cfg;
    if (!bc_cfg_build(&bc, &cfg)) {
        bc_code_free(&bc);
        bc_wasm_free(&w);
        return AN_ERR_OOM;
    }
    if (cursor > bc.nins) {
        bc_cfg_free(&cfg); bc_code_free(&bc); bc_wasm_free(&w);
        return AN_ERR_CURSOR;
    }
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_hex_field(out, "size", sz, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, "WebAssembly", 11);
    buf_dec_field(out, "version", 1, &f);
    buf_key(out, "method", &f);
    bc_wasm_emit_func(out, &w, (uint32_t)target);
    bc_emit_insn_page(out, &f, &bc, cursor, limit, bc_wasm_format, &w);
    bc_emit_blocks(out, &f, &bc, &cfg);
    bc_emit_handlers(out, &f, &bc);
    bc_emit_pseudocode(out, &f, &bc, &cfg, line_limit, bc_wasm_pseudo, &w);
    if (bc.decode_errors) buf_dec_field(out, "decode_errors", bc.decode_errors, &f);
    if (bc.unsupported) buf_dec_field(out, "unsupported_opcodes", bc.unsupported, &f);
    if (bc.truncated) buf_bool_field(out, "truncated", 1, &f);
    buf_key(out, "stop_reason", &f);
    const char *sr = bc.stop_reason ? bc.stop_reason : "complete";
    buf_json_cstr(out, sr, strlen(sr));
    buf_ch(out, '}');
    bc_cfg_free(&cfg);
    bc_code_free(&bc);
    bc_wasm_free(&w);
    return AN_OK;
}
