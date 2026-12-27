typedef struct {
    uint64_t name;
    uint64_t form;
    int64_t implicit_const;
} DAbbrevAttr;

typedef struct {
    uint64_t code;
    uint64_t tag;
    uint8_t children;
    DAbbrevAttr *attrs;
    size_t nattrs, capattrs;
} DAbbrev;

typedef struct {
    DAbbrev *items;
    size_t n, cap;
} DAbbrevTable;

typedef struct {
    const uint8_t *unit_start;
    const uint8_t *unit_end;
    const uint8_t *strsec;
    size_t strsz;
    const uint8_t *linesec;
    size_t linesz;
    const uint8_t *stroffsec;
    size_t stroffsz;
    const uint8_t *addrsec;
    size_t addrsz;
    const uint8_t *rngsec;
    size_t rngsz;
    const uint8_t *rnglsec;
    size_t rnglsz;
    const uint8_t *locsec;
    size_t locsz;
    const uint8_t *loclsec;
    size_t loclsz;
    uint64_t cu_off;
    uint64_t debug_info_off;
    uint64_t str_offsets_base;
    uint64_t addr_base;
    uint64_t rnglists_base;
    uint64_t loclists_base;
    uint64_t base_addr;
    uint64_t max_addr;
    unsigned offset_size;
    unsigned addr_size;
    unsigned version;
} DInfoCtx;

typedef struct {
    const uint8_t *str;
    size_t len;
    uint64_t u;
    const uint8_t *block;
    size_t block_len;
    uint64_t ref_off;
    uint8_t is_str;
    uint8_t is_addr;
    uint8_t is_ref;
    uint8_t is_block;
} DInfoValue;

static void dabbrev_free(DAbbrevTable *t)
{
    for (size_t i = 0; i < t->n; ++i)
        free(t->items[i].attrs);
    free(t->items);
    memset(t, 0, sizeof *t);
}

static int dabbrev_parse(uint64_t off, const char *suffix, DAbbrevTable *t)
{
    memset(t, 0, sizeof *t);
    DbgBlob sec = {0};
    if (!dbg_section_variant(".debug_abbrev", suffix, &sec) || off >= sec.size)
        return 0;
    const uint8_t *p = sec.data + off;
    const uint8_t *end = sec.data + sec.size;
    for (;;) {
        uint64_t code = 0, tag = 0;
        if (!read_uleb(&p, end, &code)) break;
        if (code == 0) break;
        if (!read_uleb(&p, end, &tag) || p >= end) break;
        uint8_t children = *p++;
        if (t->n == t->cap) {
            size_t nc = t->cap ? t->cap * 2 : 32;
            DAbbrev *next = realloc(t->items, nc * sizeof *next);
            if (!next) { dabbrev_free(t); return 0; }
            t->items = next;
            t->cap = nc;
        }
        DAbbrev *a = &t->items[t->n++];
        memset(a, 0, sizeof *a);
        a->code = code;
        a->tag = tag;
        a->children = children;
        for (;;) {
            uint64_t an = 0, af = 0;
            if (!read_uleb(&p, end, &an) || !read_uleb(&p, end, &af)) goto fail;
            if (an == 0 && af == 0)
                break;
            int64_t ic = 0;
            if (af == 0x21 && !read_sleb(&p, end, &ic))
                goto fail;
            if (a->nattrs == a->capattrs) {
                size_t nc = a->capattrs ? a->capattrs * 2 : 8;
                DAbbrevAttr *next = realloc(a->attrs, nc * sizeof *next);
                if (!next) goto fail;
                a->attrs = next;
                a->capattrs = nc;
            }
            a->attrs[a->nattrs].name = an;
            a->attrs[a->nattrs].form = af;
            a->attrs[a->nattrs].implicit_const = ic;
            a->nattrs++;
        }
    }
    return t->n > 0;
fail:
    dabbrev_free(t);
    return 0;
}

static const DAbbrev *dabbrev_find(const DAbbrevTable *t, uint64_t code)
{
    for (size_t i = 0; i < t->n; ++i)
        if (t->items[i].code == code)
            return &t->items[i];
    return NULL;
}

static int dinfo_str_at(const uint8_t *base, size_t sz, uint64_t off,
                        const uint8_t **s, size_t *n)
{
    if (!base || off >= sz)
        return 0;
    const uint8_t *p = base + off;
    const uint8_t *nul = memchr(p, 0, sz - (size_t)off);
    size_t len = nul ? (size_t)(nul - p) : sz - (size_t)off;
    *s = p;
    *n = len;
    return 1;
}

static int dinfo_read_strx(const DInfoCtx *ctx, uint64_t idx,
                           const uint8_t **s, size_t *n)
{
    if (!ctx->stroffsec || idx > (1u << 24))
        return 0;
    uint64_t base = ctx->str_offsets_base;
    if (base == 0)
        base = 8; /* DWARF5 .debug_str_offsets header */
    uint64_t at = base + idx * ctx->offset_size;
    if (at + ctx->offset_size > ctx->stroffsz)
        return 0;
    uint64_t off = ctx->offset_size == 8 ? rex_rd64(ctx->stroffsec + at)
                                         : rex_rd32(ctx->stroffsec + at);
    return dinfo_str_at(ctx->strsec, ctx->strsz, off, s, n);
}

static int dinfo_read_addrx(const DInfoCtx *ctx, uint64_t idx, uint64_t *va)
{
    if (!ctx->addrsec || idx > (1u << 24))
        return 0;
    uint64_t base = ctx->addr_base;
    if (base == 0)
        base = 8;
    uint64_t at = base + idx * ctx->addr_size;
    if (at + ctx->addr_size > ctx->addrsz)
        return 0;
    uint64_t v = 0;
    for (unsigned b = 0; b < ctx->addr_size && b < 8; ++b)
        v |= (uint64_t)ctx->addrsec[at + b] << (b * 8);
    *va = v;
    return 1;
}

static int dinfo_read_attr(const DInfoCtx *ctx, const uint8_t **pp, const uint8_t *end,
                           const DAbbrevAttr *spec, DInfoValue *v)
{
    memset(v, 0, sizeof *v);
    const uint8_t *p = *pp;
    uint64_t form = spec->form;
    if (form == 0x16) { /* DW_FORM_indirect */
        if (!read_uleb(&p, end, &form))
            return 0;
    }
    if (form == 0x21) {
        v->u = (uint64_t)spec->implicit_const;
        *pp = p;
        return 1;
    }
    switch (form) {
    case 0x01: { /* addr */
        if (p + ctx->addr_size > end) return 0;
        uint64_t x = 0;
        for (unsigned b = 0; b < ctx->addr_size && b < 8; ++b)
            x |= (uint64_t)p[b] << (b * 8);
        p += ctx->addr_size;
        v->u = x; v->is_addr = 1;
        break;
    }
    case 0x03: { /* block2 */
        if (p + 2 > end) return 0;
        uint64_t n = rex_rd16(p); p += 2;
        if (n > (uint64_t)(end - p)) return 0;
        v->block = p; v->block_len = (size_t)n; v->is_block = 1; p += n;
        break;
    }
    case 0x04: { /* block4 */
        if (p + 4 > end) return 0;
        uint64_t n = rex_rd32(p); p += 4;
        if (n > (uint64_t)(end - p)) return 0;
        v->block = p; v->block_len = (size_t)n; v->is_block = 1; p += n;
        break;
    }
    case 0x09: { /* block */
        uint64_t n = 0;
        if (!read_uleb(&p, end, &n) || n > (uint64_t)(end - p)) return 0;
        v->block = p; v->block_len = (size_t)n; v->is_block = 1; p += n;
        break;
    }
    case 0x0a: { /* block1 */
        if (p >= end) return 0;
        uint64_t n = *p++;
        if (n > (uint64_t)(end - p)) return 0;
        v->block = p; v->block_len = (size_t)n; v->is_block = 1; p += n;
        break;
    }
    case 0x18: { /* exprloc */
        uint64_t n = 0;
        if (!read_uleb(&p, end, &n) || n > (uint64_t)(end - p)) return 0;
        v->block = p; v->block_len = (size_t)n; v->is_block = 1; p += n;
        break;
    }
    case 0x05: if (p + 2 > end) return 0; v->u = rex_rd16(p); p += 2; break;
    case 0x06: if (p + 4 > end) return 0; v->u = rex_rd32(p); p += 4; break;
    case 0x07: if (p + 8 > end) return 0; v->u = rex_rd64(p); p += 8; break;
    case 0x0b: if (p + 1 > end) return 0; v->u = *p++; break;
    case 0x0c: if (p + 1 > end) return 0; v->u = *p++; break;
    case 0x0d: { int64_t sv = 0; if (!read_sleb(&p, end, &sv)) return 0; v->u = (uint64_t)sv; break; }
    case 0x0f: if (!read_uleb(&p, end, &v->u)) return 0; break;
    case 0x08: { /* string */
        const uint8_t *s = NULL; size_t n = 0;
        if (!dwarf_read_cstr(&p, end, &s, &n)) return 0;
        v->is_str = 1; v->str = s; v->len = n;
        break;
    }
    case 0x0e: { /* strp */
        if (p + ctx->offset_size > end) return 0;
        uint64_t off = ctx->offset_size == 8 ? rex_rd64(p) : rex_rd32(p);
        p += ctx->offset_size;
        if (!dinfo_str_at(ctx->strsec, ctx->strsz, off, &v->str, &v->len)) return 0;
        v->is_str = 1;
        break;
    }
    case 0x1f: { /* line_strp */
        if (p + ctx->offset_size > end) return 0;
        uint64_t off = ctx->offset_size == 8 ? rex_rd64(p) : rex_rd32(p);
        p += ctx->offset_size;
        if (!dinfo_str_at(ctx->linesec, ctx->linesz, off, &v->str, &v->len)) return 0;
        v->is_str = 1;
        break;
    }
    case 0x11: if (p + 1 > end) return 0; v->u = *p++; v->is_ref = 1; v->ref_off = ctx->cu_off + v->u; break;
    case 0x12: if (p + 2 > end) return 0; v->u = rex_rd16(p); p += 2; v->is_ref = 1; v->ref_off = ctx->cu_off + v->u; break;
    case 0x13: if (p + 4 > end) return 0; v->u = rex_rd32(p); p += 4; v->is_ref = 1; v->ref_off = ctx->cu_off + v->u; break;
    case 0x14: if (p + 8 > end) return 0; v->u = rex_rd64(p); p += 8; v->is_ref = 1; v->ref_off = ctx->cu_off + v->u; break;
    case 0x15: if (!read_uleb(&p, end, &v->u)) return 0; v->is_ref = 1; v->ref_off = ctx->cu_off + v->u; break;
    case 0x10: { /* ref_addr */
        uint64_t sz = ctx->version == 2 ? ctx->addr_size : ctx->offset_size;
        if (p + sz > end) return 0;
        v->u = sz == 8 ? rex_rd64(p) : sz == 4 ? rex_rd32(p) : sz == 2 ? rex_rd16(p) : *p;
        p += sz;
        v->is_ref = 1; v->ref_off = ctx->debug_info_off + v->u;
        break;
    }
    case 0x17: /* sec_offset */
        if (p + ctx->offset_size > end) return 0;
        v->u = ctx->offset_size == 8 ? rex_rd64(p) : rex_rd32(p);
        p += ctx->offset_size;
        break;
    case 0x19: v->u = 1; break;
    case 0x1e: if (p + 16 > end) return 0; p += 16; break;
    case 0x20: if (p + 8 > end) return 0; v->u = rex_rd64(p); p += 8; break;
    case 0x1c: if (p + 4 > end) return 0; v->u = rex_rd32(p); p += 4; break;
    case 0x24: if (p + 8 > end) return 0; v->u = rex_rd64(p); p += 8; break;
    case 0x1d: if (p + ctx->offset_size > end) return 0; v->u = ctx->offset_size == 8 ? rex_rd64(p) : rex_rd32(p); p += ctx->offset_size; break;
    case 0x1a: case 0x25: case 0x26: case 0x27: case 0x28: { /* strx */
        uint64_t idx = 0;
        if (form == 0x1a) {
            if (!read_uleb(&p, end, &idx)) return 0;
        } else {
            unsigned sz = (unsigned)(form - 0x24);
            if (p + sz > end) return 0;
            for (unsigned b = 0; b < sz; ++b) idx |= (uint64_t)p[b] << (b * 8);
            p += sz;
        }
        if (!dinfo_read_strx(ctx, idx, &v->str, &v->len)) return 0;
        v->is_str = 1;
        break;
    }
    case 0x1b: case 0x29: case 0x2a: case 0x2b: case 0x2c: { /* addrx */
        uint64_t idx = 0;
        if (form == 0x1b) {
            if (!read_uleb(&p, end, &idx)) return 0;
        } else {
            unsigned sz = (unsigned)(form - 0x28);
            if (p + sz > end) return 0;
            for (unsigned b = 0; b < sz; ++b) idx |= (uint64_t)p[b] << (b * 8);
            p += sz;
        }
        if (!dinfo_read_addrx(ctx, idx, &v->u)) return 0;
        v->is_addr = 1;
        break;
    }
    case 0x22: case 0x23: { /* loclistx/rnglistx */
        if (!read_uleb(&p, end, &v->u)) return 0;
        break;
    }
    default:
        return 0;
    }
    *pp = p;
    return 1;
}

static int dwarf_stream_offset(const uint8_t *base, uint64_t off, uint64_t *v)
{
    if (off + 8 <= G.size) { *v = rex_rd64(base + off); return 1; }
    return 0;
}

static void dwarf_type_add_range(uint32_t ti, uint64_t low, uint64_t high)
{
    if (ti == UINT32_MAX || ti >= G.ndtypes || high <= low)
        return;
    RexDwarfType *t = &G.dtypes[ti];
    if (t->nranges == t->capranges) {
        size_t nc = t->capranges ? t->capranges * 2 : 4;
        RexRange *next = realloc(t->ranges, nc * sizeof *next);
        if (!next)
            return;
        t->ranges = next;
        t->capranges = nc;
    }
    t->ranges[t->nranges++] = (RexRange){ low, high };
}

static int dwarf_rnglists_parse_at(const DInfoCtx *ctx, const RexDwarfType *t,
                                   uint64_t off, uint32_t ti)
{
    if (!ctx->rnglsec || off >= ctx->rnglsz)
        return 0;
    const uint8_t *p = ctx->rnglsec + off;
    const uint8_t *end = ctx->rnglsec + ctx->rnglsz;
    uint64_t base = ctx->base_addr;
    int any = 0;
    while (p < end) {
        uint8_t op = *p++;
        if (op == 0x00) {
            break;
        } else if (op == 0x01) {
            uint64_t idx = 0, a = 0;
            if (!read_uleb(&p, end, &idx) || !dinfo_read_addrx(ctx, idx, &a))
                break;
            base = a;
        } else if (op == 0x02) {
            uint64_t i1 = 0, i2 = 0, a1 = 0, a2 = 0;
            if (!read_uleb(&p, end, &i1) || !read_uleb(&p, end, &i2))
                break;
            if (!dinfo_read_addrx(ctx, i1, &a1) || !dinfo_read_addrx(ctx, i2, &a2))
                break;
            dwarf_type_add_range(ti, a1, a2);
            any = 1;
        } else if (op == 0x03) {
            uint64_t i1 = 0, len = 0, a1 = 0;
            if (!read_uleb(&p, end, &i1) || !read_uleb(&p, end, &len))
                break;
            if (!dinfo_read_addrx(ctx, i1, &a1))
                break;
            dwarf_type_add_range(ti, a1, a1 + len);
            any = 1;
        } else if (op == 0x04) {
            uint64_t l = 0, h = 0;
            if (!read_uleb(&p, end, &l) || !read_uleb(&p, end, &h))
                break;
            dwarf_type_add_range(ti, base + l, base + h);
            any = 1;
        } else if (op == 0x05) {
            if (p + ctx->addr_size > end) break;
            uint64_t a = 0;
            for (unsigned b = 0; b < ctx->addr_size && b < 8; ++b)
                a |= (uint64_t)p[b] << (b * 8);
            p += ctx->addr_size;
            base = a;
        } else if (op == 0x06) {
            if (p + ctx->addr_size * 2 > end) break;
            uint64_t a = 0, b2 = 0;
            for (unsigned b = 0; b < ctx->addr_size && b < 8; ++b) {
                a |= (uint64_t)p[b] << (b * 8);
                b2 |= (uint64_t)p[ctx->addr_size + b] << (b * 8);
            }
            p += ctx->addr_size * 2;
            dwarf_type_add_range(ti, a, b2);
            any = 1;
        } else if (op == 0x07) {
            if (p + ctx->addr_size > end) break;
            uint64_t a = 0, len = 0;
            for (unsigned b = 0; b < ctx->addr_size && b < 8; ++b)
                a |= (uint64_t)p[b] << (b * 8);
            p += ctx->addr_size;
            if (!read_uleb(&p, end, &len))
                break;
            dwarf_type_add_range(ti, a, a + len);
            any = 1;
        } else {
            break;
        }
    }
    (void)t;
    return any;
}

static int dwarf_ranges_parse_at(const DInfoCtx *ctx, const RexDwarfType *t,
                                 uint64_t off, uint32_t ti)
{
    if (!ctx->rngsec || off >= ctx->rngsz)
        return 0;
    const uint8_t *p = ctx->rngsec + off;
    const uint8_t *end = ctx->rngsec + ctx->rngsz;
    uint64_t base = 0;
    int have_base = 0, any = 0;
    uint64_t maxa = ctx->addr_size >= 8 ? UINT64_MAX : 0xffffffffull;
    while (p + ctx->addr_size * 2 <= end) {
        uint64_t a = 0, b2 = 0;
        for (unsigned b = 0; b < ctx->addr_size && b < 8; ++b) {
            a |= (uint64_t)p[b] << (b * 8);
            b2 |= (uint64_t)p[ctx->addr_size + b] << (b * 8);
        }
        p += ctx->addr_size * 2;
        if (a == 0 && b2 == 0)
            break;
        if (a == maxa) {
            base = b2;
            have_base = 1;
            continue;
        }
        uint64_t low = have_base ? base + a : a;
        uint64_t high = have_base ? base + b2 : b2;
        dwarf_type_add_range(ti, low, high);
        any = 1;
    }
    (void)t;
    return any;
}

static void dwarf_loc_push(RexDwarfLoc **arr, size_t *n, size_t *cap, uint64_t low,
                           uint64_t high, const uint8_t *expr, size_t expr_len,
                           int has_expr, uint64_t addr, int has_addr)
{
    if (*n == *cap) {
        size_t nc = *cap ? *cap * 2 : 4;
        RexDwarfLoc *next = realloc(*arr, nc * sizeof *next);
        if (!next)
            return;
        *arr = next;
        *cap = nc;
    }
    RexDwarfLoc *slot = &(*arr)[(*n)++];
    memset(slot, 0, sizeof *slot);
    slot->low = low;
    slot->high = high;
    slot->expr = expr;
    slot->expr_len = expr_len;
    slot->addr = addr;
    slot->has_expr = (uint8_t)(has_expr || expr_len > 0);
    slot->has_addr = (uint8_t)has_addr;
}

typedef void (*DwarfLocSink)(void *ctx, uint64_t low, uint64_t high,
                             const uint8_t *expr, size_t expr_len,
                             int has_expr, uint64_t addr, int has_addr);

static void loc_sink_type(void *ctx, uint64_t low, uint64_t high,
                          const uint8_t *expr, size_t expr_len,
                          int has_expr, uint64_t addr, int has_addr)
{
    RexDwarfType *t = ctx;
    dwarf_loc_push(&t->locs, &t->nlocs, &t->caplocs, low, high,
                   expr, expr_len, has_expr, addr, has_addr);
}

static void loc_sink_member(void *ctx, uint64_t low, uint64_t high,
                            const uint8_t *expr, size_t expr_len,
                            int has_expr, uint64_t addr, int has_addr)
{
    RexDwarfMember *m = ctx;
    dwarf_loc_push(&m->locs, &m->nlocs, &m->caplocs, low, high,
                   expr, expr_len, has_expr, addr, has_addr);
}

static int dwarf_loclists_parse_at(const DInfoCtx *ctx, uint64_t off,
                                   DwarfLocSink sink, void *sink_ctx)
{
    if (!ctx->loclsec || off >= ctx->loclsz)
        return 0;
    const uint8_t *p = ctx->loclsec + off;
    const uint8_t *end = ctx->loclsec + ctx->loclsz;
    uint64_t base = ctx->base_addr;
    int any = 0;
    while (p < end) {
        uint8_t op = *p++;
        if (op == 0x00) {
            break;
        } else if (op == 0x01) {
            uint64_t idx = 0, a = 0;
            if (!read_uleb(&p, end, &idx) || !dinfo_read_addrx(ctx, idx, &a))
                break;
            base = a;
        } else if (op == 0x02 || op == 0x03) {
            uint64_t i1 = 0, i2 = 0, a1 = 0, a2 = 0;
            if (!read_uleb(&p, end, &i1) || !read_uleb(&p, end, &i2))
                break;
            if (!dinfo_read_addrx(ctx, i1, &a1))
                break;
            if (op == 0x02) {
                if (!dinfo_read_addrx(ctx, i2, &a2))
                    break;
            } else {
                a2 = a1 + i2;
            }
            uint64_t elen = 0;
            if (!read_uleb(&p, end, &elen) || elen > (uint64_t)(end - p))
                break;
            sink(sink_ctx, a1, a2, p, (size_t)elen, elen > 0, 0, 0);
            p += elen;
            any = 1;
        } else if (op == 0x04) {
            uint64_t l = 0, h = 0, elen = 0;
            if (!read_uleb(&p, end, &l) || !read_uleb(&p, end, &h) || !read_uleb(&p, end, &elen)
                || elen > (uint64_t)(end - p))
                break;
            sink(sink_ctx, base + l, base + h, p, (size_t)elen, elen > 0, 0, 0);
            p += elen;
            any = 1;
        } else if (op == 0x05) {
            uint64_t elen = 0;
            if (!read_uleb(&p, end, &elen) || elen > (uint64_t)(end - p))
                break;
            sink(sink_ctx, 0, UINT64_MAX, p, (size_t)elen, elen > 0, 0, 0);
            p += elen;
            any = 1;
        } else if (op == 0x06) {
            if (p + ctx->addr_size > end) break;
            uint64_t a = 0;
            for (unsigned b = 0; b < ctx->addr_size && b < 8; ++b)
                a |= (uint64_t)p[b] << (b * 8);
            p += ctx->addr_size;
            base = a;
        } else if (op == 0x07) {
            if (p + ctx->addr_size * 2 > end) break;
            uint64_t a = 0, b2 = 0, elen = 0;
            for (unsigned b = 0; b < ctx->addr_size && b < 8; ++b) {
                a |= (uint64_t)p[b] << (b * 8);
                b2 |= (uint64_t)p[ctx->addr_size + b] << (b * 8);
            }
            p += ctx->addr_size * 2;
            if (!read_uleb(&p, end, &elen) || elen > (uint64_t)(end - p))
                break;
            sink(sink_ctx, a, b2, p, (size_t)elen, elen > 0, 0, 0);
            p += elen;
            any = 1;
        } else if (op == 0x08) {
            if (p + ctx->addr_size > end) break;
            uint64_t a = 0, len = 0, elen = 0;
            for (unsigned b = 0; b < ctx->addr_size && b < 8; ++b)
                a |= (uint64_t)p[b] << (b * 8);
            p += ctx->addr_size;
            if (!read_uleb(&p, end, &len) || !read_uleb(&p, end, &elen)
                || elen > (uint64_t)(end - p))
                break;
            sink(sink_ctx, a, a + len, p, (size_t)elen, elen > 0, 0, 0);
            p += elen;
            any = 1;
        } else {
            break;
        }
    }
    return any;
}

static int dwarf_loc_parse_at(const DInfoCtx *ctx, uint64_t off,
                              DwarfLocSink sink, void *sink_ctx)
{
    if (!ctx->locsec || off >= ctx->locsz)
        return 0;
    const uint8_t *p = ctx->locsec + off;
    const uint8_t *end = ctx->locsec + ctx->locsz;
    uint64_t base = 0;
    int have_base = 0, any = 0;
    uint64_t maxa = ctx->addr_size >= 8 ? UINT64_MAX : 0xffffffffull;
    while (p + ctx->addr_size * 2 <= end) {
        uint64_t a = 0, b2 = 0;
        for (unsigned b = 0; b < ctx->addr_size && b < 8; ++b) {
            a |= (uint64_t)p[b] << (b * 8);
            b2 |= (uint64_t)p[ctx->addr_size + b] << (b * 8);
        }
        p += ctx->addr_size * 2;
        if (a == 0 && b2 == 0)
            break;
        if (a == maxa) {
            base = b2;
            have_base = 1;
            continue;
        }
        if (p + 2 > end)
            break;
        uint64_t elen = rex_rd16(p);
        p += 2;
        if (elen > (uint64_t)(end - p))
            break;
        uint64_t low = have_base ? base + a : a;
        uint64_t high = have_base ? base + b2 : b2;
        sink(sink_ctx, low, high, p, (size_t)elen, elen > 0, 0, 0);
        p += elen;
        any = 1;
    }
    return any;
}

static void dwarf_decode_simple_addr(const uint8_t *block, size_t block_len,
                                     unsigned addr_size, const DInfoCtx *ctx,
                                     uint64_t *addr, uint8_t *has_addr)
{
    if (!block || block_len == 0)
        return;
    if (block_len >= 1 + addr_size && block[0] == 0x03) {
        uint64_t a = 0;
        for (unsigned b = 0; b < addr_size && b < 8; ++b)
            a |= (uint64_t)block[1 + b] << (b * 8);
        *addr = a;
        *has_addr = 1;
    } else if (block[0] == 0xa1) {
        const uint8_t *lp = block + 1;
        uint64_t idx = 0, a = 0;
        if (read_uleb(&lp, block + block_len, &idx) && dinfo_read_addrx(ctx, idx, &a)) {
            *addr = a;
            *has_addr = 1;
        }
    }
}

static void dwarf_apply_location_common(const DInfoCtx *ctx, const DInfoValue *loc,
                                        int is_index, int addr_size,
                                        int is_member,
                                        RexDwarfType *t, RexDwarfMember *m)
{
    if (loc->is_block && loc->block_len) {
        if (is_member) {
            m->loc = loc->block;
            m->loc_len = loc->block_len;
            m->has_loc = 1;
            dwarf_decode_simple_addr(loc->block, loc->block_len, addr_size, ctx,
                                     &m->loc_addr, &m->has_loc_addr);
        } else {
            t->loc = loc->block;
            t->loc_len = loc->block_len;
            t->has_loc = 1;
            dwarf_decode_simple_addr(loc->block, loc->block_len, addr_size, ctx,
                                     &t->loc_addr, &t->has_loc_addr);
        }
        return;
    }
    if (loc->is_str)
        return;
    uint64_t off = loc->u;
    if (is_index && ctx->loclsec && ctx->loclists_base) {
        uint64_t at = ctx->loclists_base + off * ctx->offset_size;
        if (at + ctx->offset_size <= ctx->loclsz) {
            uint64_t rel = ctx->offset_size == 8
                ? rex_rd64(ctx->loclsec + at) : rex_rd32(ctx->loclsec + at);
            off = ctx->loclists_base + rel;
        }
    }
    if (ctx->loclsec) {
        if (is_member)
            dwarf_loclists_parse_at(ctx, off, loc_sink_member, m);
        else
            dwarf_loclists_parse_at(ctx, off, loc_sink_type, t);
    } else if (ctx->locsec) {
        if (is_member)
            dwarf_loc_parse_at(ctx, off, loc_sink_member, m);
        else
            dwarf_loc_parse_at(ctx, off, loc_sink_type, t);
    }
}

static uint32_t dwarf_type_append(uint16_t tag, const DInfoValue *name, uint32_t cu)
{
    if (G.ndtypes == G.capdtypes) {
        size_t nc = G.capdtypes ? G.capdtypes * 2 : 128;
        RexDwarfType *next = realloc(G.dtypes, nc * sizeof *next);
        if (!next) return UINT32_MAX;
        G.dtypes = next;
        G.capdtypes = nc;
    }
    RexDwarfType *t = &G.dtypes[G.ndtypes];
    memset(t, 0, sizeof *t);
    t->tag = tag;
    t->cu = cu;
    if (name && name->is_str) {
        t->name = name->str;
        t->name_len = name->len;
        t->has_name = 1;
    }
    return (uint32_t)G.ndtypes++;
}

static RexDwarfMember *dwarf_type_add_member(uint32_t ti, const DInfoValue *name,
                                  uint64_t type_off, int has_type,
                                  int64_t off_bits, int has_off,
                                  int64_t cval, int has_const, int enumerator)
{
    if (ti == UINT32_MAX || ti >= G.ndtypes)
        return NULL;
    RexDwarfType *t = &G.dtypes[ti];
    if (t->nmembers == t->capmembers) {
        size_t nc = t->capmembers ? t->capmembers * 2 : 8;
        RexDwarfMember *next = realloc(t->members, nc * sizeof *next);
        if (!next) return NULL;
        t->members = next;
        t->capmembers = nc;
    }
    RexDwarfMember *m = &t->members[t->nmembers++];
    memset(m, 0, sizeof *m);
    if (name && name->is_str) {
        m->name = name->str;
        m->name_len = name->len;
    }
    if (has_type) {
        m->has_type = 1;
        m->type_off = type_off;
    }
    if (has_off) {
        m->has_offset = 1;
        m->offset_bits = (uint64_t)off_bits;
    }
    if (has_const) {
        m->has_const = 1;
        m->const_value = cval;
    }
    m->is_enumerator = (uint8_t)enumerator;
    return m;
}

static void dwarf_parse_unit(const uint8_t *unit, const uint8_t *unit_end,
                             const uint8_t *info_base,
                             unsigned offset_size, unsigned version, unsigned addr_size,
                             uint64_t abbrev_off, uint64_t cu_file_off, uint32_t cu_idx,
                             const uint8_t *strsec, size_t strsz,
                             const uint8_t *linesec, size_t linesz,
                             const uint8_t *stroffsec, size_t stroffsz,
                             const uint8_t *addrsec, size_t addrsz,
                             const uint8_t *rngsec, size_t rngsz,
                             const uint8_t *rnglsec, size_t rnglsz,
                             const uint8_t *locsec, size_t locsz,
                             const uint8_t *loclsec, size_t loclsz,
                             uint64_t debug_info_off, const char *suffix)
{
    DAbbrevTable tab;
    if (!dabbrev_parse(abbrev_off, suffix, &tab)) {
        dabbrev_free(&tab);
        return;
    }
    DInfoCtx ctx = {
        .unit_start = unit,
        .unit_end = unit_end,
        .strsec = strsec, .strsz = strsz,
        .linesec = linesec, .linesz = linesz,
        .stroffsec = stroffsec, .stroffsz = stroffsz,
        .addrsec = addrsec, .addrsz = addrsz,
        .rngsec = rngsec, .rngsz = rngsz,
        .rnglsec = rnglsec, .rnglsz = rnglsz,
        .locsec = locsec, .locsz = locsz,
        .loclsec = loclsec, .loclsz = loclsz,
        .cu_off = cu_file_off,
        .debug_info_off = debug_info_off,
        .offset_size = offset_size,
        .addr_size = addr_size,
        .version = version,
        .max_addr = addr_size >= 8 ? UINT64_MAX : 0xffffffffull,
    };
    const uint8_t *p = unit;
    struct { int32_t type_idx; uint16_t tag; uint64_t die_off; } stack[128];
    size_t depth = 0;
    int first = 1;
    while (p < unit_end) {
        uint64_t die_file_off = debug_info_off + (uint64_t)(p - info_base);
        uint64_t code = 0;
        if (!read_uleb(&p, unit_end, &code))
            break;
        if (code == 0) {
            if (depth > 0) {
                depth--;
                if (depth == 0)
                    break;
                continue;
            }
            break;
        }
        const DAbbrev *ab = dabbrev_find(&tab, code);
        if (!ab)
            break;
        DInfoCtx saved_ctx = ctx;
        DInfoValue name = {0}, comp_dir = {0}, producer = {0}, typeval = {0};
        DInfoValue low_pc = {0}, high_pc = {0}, byte_size = {0};
        DInfoValue data_member = {0}, bit_offset = {0}, const_val = {0};
        DInfoValue str_off_base = {0}, addr_base = {0}, origin = {0};
        DInfoValue location = {0}, decl_file = {0}, decl_line = {0};
        DInfoValue ranges_val = {0}, rnglists_base_val = {0};
        DInfoValue loclists_base_val = {0};
        DInfoValue call_file = {0}, call_line = {0}, call_column = {0};
        DInfoValue dwo_name = {0};
        int attr_bad = 0;
        int have_byte_size = 0, have_type = 0, have_data_member = 0;
        int have_bit_offset = 0, have_const = 0, have_low_pc = 0, have_high_pc = 0;
        int have_origin = 0, have_location = 0, have_decl_file = 0, have_decl_line = 0;
        int have_ranges = 0, ranges_is_index = 0, have_rnglists_base = 0;
        int have_loclists_base = 0, location_is_index = 0;
        int have_call_file = 0, have_call_line = 0, have_call_column = 0;
        for (size_t ai = 0; ai < ab->nattrs; ++ai) {
            DInfoValue v;
            if (!dinfo_read_attr(&ctx, &p, unit_end, &ab->attrs[ai], &v)) {
                attr_bad = 1;
                p = unit_end;
                break;
            }
            uint64_t an = ab->attrs[ai].name;
            uint64_t form = ab->attrs[ai].form;
            switch (an) {
            case 0x03: name = v; break;
            case 0x1b: comp_dir = v; break;
            case 0x25: producer = v; break;
            case 0x11: low_pc = v; have_low_pc = 1; break;
            case 0x12: high_pc = v; have_high_pc = 1; break;
            case 0x0b: byte_size = v; have_byte_size = 1; break;
            case 0x49: typeval = v; have_type = 1; break;
            case 0x38: data_member = v; have_data_member = 1; break;
            case 0x0c: bit_offset = v; have_bit_offset = 1; break;
            case 0x1c: const_val = v; have_const = 1; break;
            case 0x72: str_off_base = v; break;
            case 0x73: addr_base = v; break;
            case 0x31: origin = v; have_origin = 1; break;
            case 0x47: origin = v; have_origin = 1; break;
            case 0x02:
                location = v; have_location = 1;
                location_is_index = form == 0x22;
                break;
            case 0x3a: decl_file = v; have_decl_file = 1; break;
            case 0x3b: decl_line = v; have_decl_line = 1; break;
            case 0x55:
                ranges_val = v; have_ranges = 1;
                ranges_is_index = ab->attrs[ai].form == 0x23;
                break;
            case 0x74: rnglists_base_val = v; have_rnglists_base = 1; break;
            case 0x8c: loclists_base_val = v; have_loclists_base = 1; break;
            case 0x57: call_column = v; have_call_column = 1; break;
            case 0x58: call_file = v; have_call_file = 1; break;
            case 0x59: call_line = v; have_call_line = 1; break;
            case 0x76: case 0x213: dwo_name = v; break;
            default: break;
            }
        }
        if (attr_bad)
            break;
        if (dwo_name.is_str && dwo_name.len && !G.dwo_name[0]) {
            size_t dl = dwo_name.len < sizeof G.dwo_name - 1
                ? dwo_name.len : sizeof G.dwo_name - 1;
            memcpy(G.dwo_name, dwo_name.str, dl);
            G.dwo_name[dl] = 0;
        }
        if (first) {
            RexDwarfUnit *u = NULL;
            if (G.ndunits == G.capdunits) {
                size_t nc = G.capdunits ? G.capdunits * 2 : 8;
                RexDwarfUnit *next = realloc(G.dunits, nc * sizeof *next);
                if (next) { G.dunits = next; G.capdunits = nc; }
            }
            if (G.ndunits < G.capdunits) {
                u = &G.dunits[G.ndunits++];
                memset(u, 0, sizeof *u);
                u->offset = cu_file_off;
                u->version = (uint16_t)version;
                u->addr_size = (uint8_t)addr_size;
                u->is_dwarf64 = offset_size == 8;
                if (name.is_str) { u->name = name.str; u->name_len = name.len; }
                if (comp_dir.is_str) { u->comp_dir = comp_dir.str; u->comp_dir_len = comp_dir.len; }
                if (producer.is_str) { u->producer = producer.str; u->producer_len = producer.len; }
                if (have_low_pc) u->low_pc = low_pc.u;
                u->str_offsets_base = str_off_base.u;
                u->addr_base = addr_base.u;
            }
            if (str_off_base.u) ctx.str_offsets_base = str_off_base.u;
            if (addr_base.u) ctx.addr_base = addr_base.u;
            if (have_rnglists_base) ctx.rnglists_base = rnglists_base_val.u;
            if (have_loclists_base) ctx.loclists_base = loclists_base_val.u;
            if (have_low_pc) ctx.base_addr = low_pc.u;
            if (ab->children && depth < 128) {
                stack[depth].type_idx = -1;
                stack[depth].tag = (uint16_t)ab->tag;
                stack[depth].die_off = die_file_off;
                depth++;
            } else if (!ab->children) {
                break;
            }
            first = 0;
            continue;
        }
        int32_t new_type = -1;
        uint16_t tag = (uint16_t)ab->tag;
        int is_type = (tag == 0x13 || tag == 0x02 || tag == 0x17 || tag == 0x04
                       || tag == 0x16 || tag == 0x24 || tag == 0x0f || tag == 0x10
                       || tag == 0x26 || tag == 0x35 || tag == 0x37 || tag == 0x01
                       || tag == 0x21 || tag == 0x2e || tag == 0x34 || tag == 0x1d);
        if (is_type) {
            uint32_t ti = dwarf_type_append(tag, &name, cu_idx);
            if (ti != UINT32_MAX) {
                new_type = (int32_t)ti;
                RexDwarfType *t = &G.dtypes[ti];
                t->die_off = die_file_off;
                if (have_byte_size) {
                    t->byte_size = byte_size.u;
                    t->has_size = 1;
                }
                if (have_type && typeval.is_ref) {
                    t->type_off = typeval.ref_off;
                    t->has_type = 1;
                }
                if (have_origin && origin.is_ref) {
                    t->origin_off = origin.ref_off;
                    t->has_origin = 1;
                }
                if (have_low_pc) {
                    t->low_pc = low_pc.u;
                    t->has_low_pc = 1;
                    if (have_high_pc) {
                        if (high_pc.is_addr)
                            t->high_pc = high_pc.u;
                        else
                            t->high_pc = low_pc.u + high_pc.u;
                    }
                }
                if (have_location)
                    dwarf_apply_location_common(&ctx, &location, location_is_index,
                                                addr_size, 0, t, NULL);
                if (have_decl_file && !decl_file.is_str) {
                    t->decl_file = decl_file.u;
                    t->has_decl_file = 1;
                }
                if (have_decl_line && !decl_line.is_str) {
                    t->decl_line = decl_line.u;
                    t->has_decl_line = 1;
                }
                if (have_ranges && !ranges_val.is_str) {
                    uint64_t roff = ranges_val.u;
                    if (tag == 0x1d || tag == 0x2e || tag == 0x34) {
                        if (ctx.rnglsec) {
                            if (ranges_is_index && ctx.rnglists_base) {
                                uint64_t at = ctx.rnglists_base + roff * ctx.offset_size;
                                if (at + ctx.offset_size <= ctx.rnglsz) {
                                    uint64_t rel = ctx.offset_size == 8
                                        ? rex_rd64(ctx.rnglsec + at)
                                        : rex_rd32(ctx.rnglsec + at);
                                    roff = ctx.rnglists_base + rel;
                                }
                            }
                            dwarf_rnglists_parse_at(&ctx, t, roff, ti);
                        } else {
                            dwarf_ranges_parse_at(&ctx, t, roff, ti);
                        }
                    }
                }
                if (have_call_file && !call_file.is_str) {
                    t->call_file = call_file.u;
                    t->has_call_file = 1;
                }
                if (have_call_line && !call_line.is_str) {
                    t->call_line = call_line.u;
                    t->has_call_line = 1;
                }
                if (have_call_column && !call_column.is_str) {
                    t->call_column = call_column.u;
                    t->has_call_column = 1;
                }
                if (tag == 0x1d || tag == 0x34) {
                    for (size_t k = depth; k > 0; --k) {
                        if (stack[k - 1].type_idx >= 0) {
                            if (tag == 0x1d && stack[k - 1].tag != 0x2e)
                                continue;
                            t->parent_off = stack[k - 1].die_off;
                            t->has_parent = 1;
                            break;
                        }
                    }
                }
            }
        }
        if ((tag == 0x0d || tag == 0x28 || tag == 0x05) && depth > 0
            && !(tag == 0x05 && !name.is_str && !have_type && !have_origin)) {
            int32_t parent = -1;
            for (size_t k = depth; k > 0; --k) {
                if (stack[k - 1].type_idx >= 0) {
                    parent = stack[k - 1].type_idx;
                    break;
                }
            }
            int has_off = 0;
            int64_t off_bits = 0;
            if (have_data_member && data_member.is_block && data_member.block_len >= 2
                && data_member.block[0] == 0x23) {
                const uint8_t *bp = data_member.block + 1;
                uint64_t val = 0;
                if (read_uleb(&bp, data_member.block + data_member.block_len, &val)) {
                    has_off = 1;
                    off_bits = (int64_t)(val * 8);
                }
            } else if (have_data_member && !data_member.is_str) {
                has_off = 1;
                off_bits = (int64_t)data_member.u * 8;
            }
            if (have_bit_offset) {
                has_off = 1;
                off_bits = (int64_t)bit_offset.u;
            }
            RexDwarfMember *nm = dwarf_type_add_member((uint32_t)parent, &name,
                                  typeval.ref_off, have_type && typeval.is_ref,
                                  off_bits, has_off,
                                  (int64_t)const_val.u, have_const || tag == 0x28,
                                  tag == 0x28);
            if (nm)
                nm->die_off = die_file_off;
            if (nm && have_origin && origin.is_ref) {
                nm->origin_off = origin.ref_off;
                nm->has_origin = 1;
            }
            if (nm && have_location)
                dwarf_apply_location_common(&ctx, &location, location_is_index,
                                            addr_size, 1, NULL, nm);
        }
        if (ab->children && depth < 128) {
            stack[depth].type_idx = new_type;
            stack[depth].tag = tag;
            stack[depth].die_off = die_file_off;
            depth++;
        }
        (void)saved_ctx;
    }
    dabbrev_free(&tab);
}

static void dwarf_load_info_section(const char *suffix, uint64_t base_off)
{
    char sname[64];
    snprintf(sname, sizeof sname, ".debug_info%s", suffix ? suffix : "");
    DbgBlob di = {0}, ss = {0}, lss = {0}, sos = {0}, ads = {0};
    DbgBlob rng = {0}, rngl = {0}, loc = {0}, locl = {0};
    if (!dbg_section_variant(".debug_info", suffix, &di) || di.size == 0)
        return;
    dbg_section_variant(".debug_str", suffix, &ss);
    dbg_section_variant(".debug_str_offsets", suffix, &sos);
    dbg_section_variant(".debug_rnglists", suffix, &rngl);
    dbg_section_variant(".debug_loclists", suffix, &locl);
    if (suffix && suffix[0]) {
        dbg_section(".debug_line_str", &lss);
        dbg_section(".debug_addr", &ads);
        dbg_section(".debug_ranges", &rng);
        dbg_section(".debug_loc", &loc);
    } else {
        dbg_section(".debug_line_str", &lss);
        dbg_section(".debug_addr", &ads);
        dbg_section(".debug_ranges", &rng);
        dbg_section(".debug_loc", &loc);
    }
    const uint8_t *strsec = ss.data, *linesec = lss.data;
    const uint8_t *stroffsec = sos.data, *addrsec = ads.data;
    size_t strsz = ss.size, linesz = lss.size;
    size_t stroffsz = sos.size, addrsz = ads.size;
    const uint8_t *base = di.data;
    const uint8_t *end = base + di.size;
    const uint8_t *p = base;
    uint64_t info_base_off = base_off ? base_off : di.file_off;
    uint32_t cu_idx = (uint32_t)G.ndunits;
    while (p + 4 <= end) {
        const uint8_t *unit = p;
        uint64_t len = rex_rd32(p);
        p += 4;
        unsigned offset_size = 4;
        if (len == 0xffffffffu) {
            if (p + 8 > end) break;
            len = rex_rd64(p);
            p += 8;
            offset_size = 8;
        }
        if (len == 0 || len > (uint64_t)(end - p)) break;
        const uint8_t *unit_end = p + len;
        if (p + 2 > unit_end) break;
        uint16_t version = rex_rd16(p);
        p += 2;
        if (version < 2 || version > 5) { p = unit_end; continue; }
        uint8_t unit_type = 1;
        unsigned addr_size = 8;
        if (version >= 5) {
            if (p + 2 > unit_end) { p = unit_end; continue; }
            unit_type = *p++;
            addr_size = *p++;
        }
        if (version >= 5 && unit_type != 1 && unit_type != 3
            && unit_type != 4 && unit_type != 5 && unit_type != 6) {
            p = unit_end;
            continue;
        }
        if (p + offset_size > unit_end) { p = unit_end; continue; }
        uint64_t abbrev_off = offset_size == 8 ? rex_rd64(p) : rex_rd32(p);
        p += offset_size;
        if (version >= 5 && (unit_type == 4 || unit_type == 5)) {
            if (p + 8 > unit_end) { p = unit_end; continue; }
            p += 8; /* DWO id */
        } else if (version >= 5 && (unit_type == 2 || unit_type == 6)) {
            if (p + 8 + offset_size > unit_end) { p = unit_end; continue; }
            p += 8 + offset_size; /* type signature + type offset */
        }
        if (version <= 4) {
            if (p >= unit_end) { p = unit_end; continue; }
            addr_size = *p++;
        }
        uint64_t cu_file_off = info_base_off + (uint64_t)(unit - di.data);
        dwarf_parse_unit(p, unit_end, di.data,
                         offset_size, version, addr_size,
                         abbrev_off, cu_file_off, cu_idx,
                         strsec, strsz, linesec, linesz,
                         stroffsec, stroffsz, addrsec, addrsz,
                         rng.data, rng.size, rngl.data, rngl.size,
                         loc.data, loc.size, locl.data, locl.size,
                         info_base_off, suffix);
        cu_idx++;
        p = unit_end;
    }
    (void)sname;
}

static void ensure_dwarf_loaded(void)
{
    if (G.dwarf_loaded)
        return;
    G.dwarf_loaded = 1;
    G.dwarf_valid = 0;
    dwarf_load_info_section("", 0);
    if (G.dwo_name[0]) {
        ensure_dwo_file();
        if (G.dwo_valid)
            dwarf_load_info_section(".dwo", 0x40000000ull);
    }
    G.dwarf_valid = G.ndtypes > 0 || G.ndunits > 0;
}

static const RexDwarfType *dwarf_type_by_off(uint64_t off)
{
    size_t lo = 0, hi = G.ndtypes;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (G.dtypes[mid].die_off < off) lo = mid + 1; else hi = mid;
    }
    if (lo < G.ndtypes && G.dtypes[lo].die_off == off)
        return &G.dtypes[lo];
    return NULL;
}

static void dwarf_type_label_into(uint64_t off, Buf *b, int depth)
{
    if (depth > 8)
        return;
    const RexDwarfType *t = dwarf_type_by_off(off);
    if (!t)
        return;
    if (t->has_name) {
        buf_put(b, t->name, t->name_len);
        return;
    }
    switch (t->tag) {
    case 0x0f: /* pointer */
        dwarf_type_label_into(t->type_off, b, depth + 1);
        if (b->len == 0) buf_lit(b, "void");
        buf_ch(b, '*');
        break;
    case 0x10: /* reference */
        dwarf_type_label_into(t->type_off, b, depth + 1);
        if (b->len == 0) buf_lit(b, "void");
        buf_ch(b, '&');
        break;
    case 0x26: /* const */
        buf_lit(b, "const ");
        dwarf_type_label_into(t->type_off, b, depth + 1);
        break;
    case 0x35: /* volatile */
        buf_lit(b, "volatile ");
        dwarf_type_label_into(t->type_off, b, depth + 1);
        break;
    case 0x16: /* typedef */
    case 0x37: /* restrict */
        dwarf_type_label_into(t->type_off, b, depth + 1);
        break;
    case 0x01: /* array */
        dwarf_type_label_into(t->type_off, b, depth + 1);
        buf_lit(b, "[]");
        break;
    default:
        break;
    }
}

static const RexDwarfType *dwarf_metadata_type(const RexDwarfType *t)
{
    for (int depth = 0; t && depth < 8; ++depth) {
        if (t->has_name && t->has_type)
            return t;
        if (!t->has_origin)
            return t;
        const RexDwarfType *o = dwarf_type_by_off(t->origin_off);
        if (!o)
            return t;
        t = o;
    }
    return t;
}

static int dwarf_type_covers(const RexDwarfType *t, uint64_t addr)
{
    if (t->has_low_pc && t->high_pc > t->low_pc
        && addr >= t->low_pc && addr < t->high_pc)
        return 1;
    for (size_t i = 0; i < t->nranges; ++i) {
        if (addr >= t->ranges[i].low && addr < t->ranges[i].high)
            return 1;
    }
    return 0;
}

static const RexDwarfType *dwarf_subprogram_at(uint64_t addr)
{
    for (size_t i = 0; i < G.ndtypes; ++i) {
        const RexDwarfType *t = &G.dtypes[i];
        if (t->tag != 0x2e)
            continue;
        if (dwarf_type_covers(t, addr))
            return t;
    }
    return NULL;
}

static const char *dwarf_tag_name(uint16_t tag)
{
    switch (tag) {
    case 0x13: return "struct";
    case 0x02: return "class";
    case 0x17: return "union";
    case 0x04: return "enum";
    case 0x16: return "typedef";
    case 0x24: return "base";
    case 0x0f: return "pointer";
    case 0x10: return "reference";
    case 0x26: return "const";
    case 0x35: return "volatile";
    case 0x37: return "restrict";
    case 0x01: return "array";
    case 0x21: return "subrange";
    case 0x05: return "formal_parameter";
    case 0x2e: return "subprogram";
    case 0x34: return "variable";
    case 0x1d: return "inlined_subroutine";
    default: return "other";
    }
}

static const char *dwarf_x86_reg_name(unsigned n)
{
    static const char *const names[17] = {
        "rax", "rdx", "rcx", "rbx", "rsi", "rdi", "rbp", "rsp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip"
    };
    return n < 17 ? names[n] : NULL;
}

static int dwarf_expr_text(const uint8_t *loc, size_t len, Buf *b)
{
    const uint8_t *p = loc;
    const uint8_t *end = loc + len;
    int count = 0;
    static const char hx[] = "0123456789abcdef";
    (void)hx;
    while (p < end) {
        if (count++) buf_ch(b, ' ');
        uint8_t op = *p++;
        if (op == 0x03) {
            if (p + 8 > end) return 0;
            uint64_t a = rex_rd64(p);
            p += 8;
            buf_lit(b, "addr ");
            buf_hex(b, a);
        } else if (op == 0x06) {
            buf_lit(b, "deref");
        } else if (op >= 0x08 && op <= 0x0f) {
            unsigned width = 1u << ((op - 0x08) / 2);
            int is_signed = ((op - 0x08) & 1) != 0;
            if (p + width > end) return 0;
            uint64_t v = 0;
            for (unsigned i = 0; i < width; ++i) v |= (uint64_t)p[i] << (i * 8);
            p += width;
            buf_lit(b, "const ");
            if (is_signed) {
                int64_t sv = (int64_t)(v << (64 - width * 8)) >> (64 - width * 8);
                buf_i64(b, sv);
            } else {
                buf_dec(b, v);
            }
        } else if (op == 0x10 || op == 0x11) {
            uint64_t v = 0;
            if (op == 0x10) {
                if (!read_uleb(&p, end, &v)) return 0;
                buf_lit(b, "const ");
                buf_dec(b, v);
            } else {
                int64_t sv = 0;
                if (!read_sleb(&p, end, &sv)) return 0;
                buf_lit(b, "const ");
                buf_i64(b, sv);
            }
        } else if (op == 0x23) {
            uint64_t v = 0;
            if (!read_uleb(&p, end, &v)) return 0;
            buf_lit(b, "plus_uconst ");
            buf_dec(b, v);
        } else if (op == 0x15) {
            if (p >= end) return 0;
            p++;
            buf_lit(b, "pick");
        } else if (op >= 0x12 && op <= 0x2f) {
            static const char *const names[] = {
                "dup","drop","over","pick","swap","rot","xderef","abs","and",
                "div","minus","mod","mul","neg","not","or","plus","plus_uconst",
                "shl","shr","shra","xor","bra","eq","ge","gt","le","lt","ne","skip"
            };
            unsigned idx = (unsigned)(op - 0x12);
            if (idx >= sizeof names / sizeof names[0]) return 0;
            buf_lit(b, names[idx]);
            if (op == 0x28 || op == 0x2f) {
                int16_t d = 0;
                if (p + 2 > end) return 0;
                d = (int16_t)rex_rd16(p); p += 2;
                buf_ch(b, ' '); buf_i64(b, d);
            }
        } else if (op >= 0x30 && op <= 0x4f) {
            buf_lit(b, "lit ");
            buf_dec(b, (uint64_t)(op - 0x30));
        } else if (op >= 0x50 && op <= 0x6f) {
            unsigned rn = (unsigned)(op - 0x50);
            const char *nm = dwarf_x86_reg_name(rn);
            buf_lit(b, "reg ");
            if (nm) buf_lit(b, nm); else { buf_lit(b, "reg"); buf_dec(b, rn); }
        } else if (op >= 0x70 && op <= 0x8f) {
            unsigned rn = (unsigned)(op - 0x70);
            int64_t off = 0;
            if (!read_sleb(&p, end, &off)) return 0;
            const char *nm = dwarf_x86_reg_name(rn);
            buf_lit(b, "breg ");
            if (nm) buf_lit(b, nm); else { buf_lit(b, "reg"); buf_dec(b, rn); }
            if (off >= 0) { buf_ch(b, '+'); buf_dec(b, (uint64_t)off); }
            else { buf_ch(b, '-'); buf_dec(b, (uint64_t)(-(off + 1)) + 1); }
        } else if (op == 0x90) {
            uint64_t rn = 0;
            if (!read_uleb(&p, end, &rn)) return 0;
            const char *nm = dwarf_x86_reg_name((unsigned)rn);
            buf_lit(b, "reg ");
            if (nm) buf_lit(b, nm); else { buf_lit(b, "reg"); buf_dec(b, rn); }
        } else if (op == 0x91) {
            int64_t off = 0;
            if (!read_sleb(&p, end, &off)) return 0;
            buf_lit(b, "fbreg ");
            buf_i64(b, off);
        } else if (op == 0x92) {
            uint64_t rn = 0;
            int64_t off = 0;
            if (!read_uleb(&p, end, &rn) || !read_sleb(&p, end, &off)) return 0;
            buf_lit(b, "breg ");
            const char *nm = dwarf_x86_reg_name((unsigned)rn);
            if (nm) buf_lit(b, nm); else { buf_lit(b, "reg"); buf_dec(b, rn); }
            if (off >= 0) { buf_ch(b, '+'); buf_dec(b, (uint64_t)off); }
            else { buf_ch(b, '-'); buf_dec(b, (uint64_t)(-(off + 1)) + 1); }
        } else if (op == 0x93) {
            uint64_t v = 0;
            if (!read_uleb(&p, end, &v)) return 0;
            buf_lit(b, "piece "); buf_dec(b, v);
        } else if (op == 0x94 || op == 0x95) {
            if (p >= end) return 0;
            uint64_t v = *p++;
            buf_lit(b, op == 0x94 ? "deref_size " : "xderef_size ");
            buf_dec(b, v);
        } else if (op == 0x96) {
            buf_lit(b, "nop");
        } else if (op == 0x9c) {
            buf_lit(b, "cfa");
        } else if (op == 0x9d) {
            uint64_t a = 0, bs = 0;
            if (!read_uleb(&p, end, &a) || !read_uleb(&p, end, &bs)) return 0;
            buf_lit(b, "bit_piece "); buf_dec(b, a); buf_ch(b, ' '); buf_dec(b, bs);
        } else if (op == 0x9e) {
            uint64_t v = 0;
            if (!read_uleb(&p, end, &v)) return 0;
            buf_lit(b, "implicit_value "); buf_dec(b, v);
        } else if (op == 0x9f) {
            buf_lit(b, "stack_value");
        } else if (op == 0xa1) {
            uint64_t v = 0;
            if (!read_uleb(&p, end, &v)) return 0;
            buf_lit(b, "addrx "); buf_dec(b, v);
        } else if (op == 0xa2) {
            uint64_t v = 0;
            if (!read_uleb(&p, end, &v)) return 0;
            buf_lit(b, "constx "); buf_dec(b, v);
        } else {
            return 0;
        }
    }
    return count > 0;
}

static int dwarf_format_expr_common(const uint8_t *loc, size_t loc_len,
                                    int has_addr, uint64_t addr,
                                    const char **kind_out, Buf *b)
{
    if (has_addr) {
        *kind_out = "address";
        buf_hex(b, addr);
        return 1;
    }
    if (!loc || !loc_len)
        return 0;
    const uint8_t *p = loc;
    const uint8_t *end = p + loc_len;
    if (p < end && *p >= 0x50 && *p <= 0x6f) {
        const char *rn = dwarf_x86_reg_name((unsigned)(*p - 0x50));
        if (rn) {
            *kind_out = "reg";
            buf_lit(b, rn);
            return 1;
        }
    }
    if (p < end && *p >= 0x70 && *p <= 0x8f) {
        unsigned rn = (unsigned)(*p - 0x70);
        const char *name = dwarf_x86_reg_name(rn);
        p++;
        int64_t off = 0;
        if (p >= end || !read_sleb(&p, end, &off))
            return 0;
        *kind_out = "breg";
        if (name) buf_lit(b, name);
        else { buf_lit(b, "reg"); buf_dec(b, rn); }
        if (off >= 0) { buf_ch(b, '+'); buf_dec(b, (uint64_t)off); }
        else { buf_ch(b, '-'); buf_dec(b, (uint64_t)(-(off + 1)) + 1); }
        return 1;
    }
    if (p < end && *p == 0x91) {
        p++;
        int64_t off = 0;
        if (p >= end || !read_sleb(&p, end, &off))
            return 0;
        *kind_out = "fbreg";
        buf_i64(b, off);
        return 1;
    }
    if (p < end && *p == 0x9c) {
        *kind_out = "cfa";
        buf_lit(b, "cfa");
        return 1;
    }
    Buf text = {0};
    if (dwarf_expr_text(loc, loc_len, &text) && text.len) {
        *kind_out = "expr";
        buf_put(b, text.data, text.len);
        free(text.data);
        return 1;
    }
    free(text.data);
    static const char hx[] = "0123456789abcdef";
    *kind_out = "expr";
    size_t n = loc_len < 64 ? loc_len : 64;
    for (size_t i = 0; i < n; ++i) {
        buf_ch(b, hx[loc[i] >> 4]);
        buf_ch(b, hx[loc[i] & 15]);
    }
    return 1;
}

static int dwarf_format_location(const RexDwarfType *t, const char **kind_out, Buf *b)
{
    if (!t->has_loc || !t->loc_len)
        return 0;
    return dwarf_format_expr_common(t->loc, t->loc_len, t->has_loc_addr,
                                    t->loc_addr, kind_out, b);
}

static void emit_dwarf_locations(Buf *out, int *first,
                                 const uint8_t *loc, size_t loc_len,
                                 int has_loc, int has_addr, uint64_t addr,
                                 const RexDwarfLoc *locs, size_t nlocs)
{
    if (has_loc && loc_len) {
        const char *lk = NULL;
        Buf lb = {0};
        if (dwarf_format_expr_common(loc, loc_len, has_addr, addr, &lk, &lb) && lk) {
            buf_key(out, "location_kind", first);
            buf_json_cstr(out, lk, strlen(lk));
            buf_key(out, "location", first);
            buf_json_str(out, lb.data, lb.len);
        }
        free(lb.data);
    }
    if (nlocs) {
        buf_key(out, "locations", first);
        buf_ch(out, '[');
        for (size_t i = 0; i < nlocs; ++i) {
            const RexDwarfLoc *l = &locs[i];
            if (i) buf_ch(out, ',');
            buf_ch(out, '{');
            int lf = 1;
            buf_hex_field(out, "low", l->low, &lf);
            buf_hex_field(out, "high", l->high, &lf);
            const char *lk = NULL;
            Buf lb = {0};
            if (l->has_addr) {
                dwarf_format_expr_common(NULL, 0, 1, l->addr, &lk, &lb);
            } else if (l->has_expr) {
                dwarf_format_expr_common(l->expr, l->expr_len, 0, 0, &lk, &lb);
            }
            if (lk) {
                buf_key(out, "location_kind", &lf);
                buf_json_cstr(out, lk, strlen(lk));
                buf_key(out, "location", &lf);
                buf_json_str(out, lb.data, lb.len);
            }
            free(lb.data);
            buf_ch(out, '}');
        }
        buf_ch(out, ']');
    }
}

static void dwarf_member_meta(const RexDwarfMember *m, const uint8_t **name,
                              size_t *name_len, uint64_t *type_off, int *has_type)
{
    *name = m->name;
    *name_len = m->name_len;
    *type_off = m->type_off;
    *has_type = m->has_type;
    if (m->has_origin && (!m->name || !m->has_type)) {
        const RexDwarfType *ot = dwarf_type_by_off(m->origin_off);
        const RexDwarfType *om = ot ? dwarf_metadata_type(ot) : NULL;
        if (om) {
            if (!*name && om->has_name) {
                *name = om->name;
                *name_len = om->name_len;
            }
            if (!*has_type && om->has_type) {
                *type_off = om->type_off;
                *has_type = 1;
            }
        }
        if (!*name || !*has_type) {
            for (size_t di = 0; di < G.ndtypes && (!*name || !*has_type); ++di) {
                const RexDwarfType *t = &G.dtypes[di];
                for (size_t mi = 0; mi < t->nmembers; ++mi) {
                    const RexDwarfMember *om2 = &t->members[mi];
                    if (om2->die_off != m->origin_off)
                        continue;
                    if (!*name && om2->name) {
                        *name = om2->name;
                        *name_len = om2->name_len;
                    }
                    if (!*has_type && om2->has_type) {
                        *type_off = om2->type_off;
                        *has_type = 1;
                    }
                    break;
                }
            }
        }
    }
}

static int emit_dwarf_query(Buf *out, uint64_t cursor, uint64_t limit,
                            const uint8_t *name, size_t name_len)
{
    if (limit == 0 || limit > 512)
        return AN_ERR_ARGS;
    ensure_dwarf_loaded();
    buf_ch(out, '{');
    int first = 1;
    buf_dec_field(out, "schema_version", 1, &first);
    buf_bool_field(out, "available", G.dwarf_valid, &first);
    buf_key(out, "units", &first);
    buf_ch(out, '[');
    for (size_t i = 0; i < G.ndunits; ++i) {
        const RexDwarfUnit *u = &G.dunits[i];
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int uf = 1;
        buf_hex_field(out, "offset", u->offset, &uf);
        buf_dec_field(out, "version", u->version, &uf);
        buf_dec_field(out, "address_size", u->addr_size, &uf);
        if (u->name) buf_str_field(out, "name", u->name, u->name_len, &uf);
        if (u->comp_dir) buf_str_field(out, "comp_dir", u->comp_dir, u->comp_dir_len, &uf);
        if (u->producer) buf_str_field(out, "producer", u->producer, u->producer_len, &uf);
        if (u->low_pc) buf_hex_field(out, "low_pc", u->low_pc, &uf);
        if (u->str_offsets_base) buf_hex_field(out, "str_offsets_base", u->str_offsets_base, &uf);
        if (u->addr_base) buf_hex_field(out, "addr_base", u->addr_base, &uf);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_dec_field(out, "type_count", G.ndtypes, &first);
    buf_key(out, "types", &first);
    buf_ch(out, '[');
    Buf tbuf = {0};
    size_t i = cursor < G.ndtypes ? (size_t)cursor : G.ndtypes;
    uint64_t rows = 0;
    int more = 0;
    uint64_t next = 0;
    while (i < G.ndtypes) {
        const RexDwarfType *t = &G.dtypes[i];
        const RexDwarfType *meta = dwarf_metadata_type(t);
        int match = 1;
        if (name_len > 0) {
            match = 0;
            if (meta->has_name && meta->name_len >= name_len) {
                for (size_t k = 0; k + name_len <= meta->name_len; ++k) {
                    if (memcmp(meta->name + k, name, name_len) == 0) {
                        match = 1;
                        break;
                    }
                }
            }
        }
        if (!match) {
            i++;
            continue;
        }
        if (rows == limit) {
            more = 1;
            next = i;
            break;
        }
        if (rows) buf_ch(out, ',');
        buf_ch(out, '{');
        int tf = 1;
        if (meta->has_name)
            buf_str_field(out, "name", meta->name, meta->name_len, &tf);
        buf_key(out, "kind", &tf);
        const char *kn = dwarf_tag_name(t->tag);
        buf_json_cstr(out, kn, strlen(kn));
        buf_hex_field(out, "offset", t->die_off, &tf);
        if (t->has_size) buf_hex_field(out, "size", t->byte_size, &tf);
        buf_dec_field(out, "cu", t->cu, &tf);
        if (t->has_low_pc) {
            buf_hex_field(out, "low_pc", t->low_pc, &tf);
            if (t->high_pc > t->low_pc)
                buf_hex_field(out, "high_pc", t->high_pc, &tf);
        }
        if (t->has_decl_file) buf_dec_field(out, "decl_file", t->decl_file, &tf);
        if (t->has_decl_line) buf_dec_field(out, "decl_line", t->decl_line, &tf);
        emit_dwarf_locations(out, &tf, t->loc, t->loc_len, t->has_loc,
                             t->has_loc_addr, t->loc_addr, t->locs, t->nlocs);
        if (t->nranges) {
            buf_key(out, "ranges", &tf);
            buf_ch(out, '[');
            for (size_t ri = 0; ri < t->nranges; ++ri) {
                if (ri) buf_ch(out, ',');
                buf_ch(out, '{');
                int rf = 1;
                buf_hex_field(out, "low", t->ranges[ri].low, &rf);
                buf_hex_field(out, "high", t->ranges[ri].high, &rf);
                buf_ch(out, '}');
            }
            buf_ch(out, ']');
        }
        if (t->has_call_file) buf_dec_field(out, "call_file", t->call_file, &tf);
        if (t->has_call_line) buf_dec_field(out, "call_line", t->call_line, &tf);
        if (t->has_call_column) buf_dec_field(out, "call_column", t->call_column, &tf);
        if (t->has_parent) {
            const RexDwarfType *pt = dwarf_type_by_off(t->parent_off);
            const RexDwarfType *pm = pt ? dwarf_metadata_type(pt) : NULL;
            if (pm && pm->has_name)
                buf_str_field(out, "parent", pm->name, pm->name_len, &tf);
            else
                buf_hex_field(out, "parent_offset", t->parent_off, &tf);
        }
        if (meta->has_type) {
            buf_reset(&tbuf);
            dwarf_type_label_into(meta->type_off, &tbuf, 0);
            if (tbuf.len)
                buf_str_field(out, "type", tbuf.data, tbuf.len, &tf);
            else
                buf_hex_field(out, "type_offset", meta->type_off, &tf);
        }
        if (meta->nmembers) {
            buf_key(out, "members", &tf);
            buf_ch(out, '[');
            for (size_t mi = 0; mi < meta->nmembers; ++mi) {
                const RexDwarfMember *m = &meta->members[mi];
                if (mi) buf_ch(out, ',');
                buf_ch(out, '{');
                int mf = 1;
                const uint8_t *mname = NULL;
                size_t mnlen = 0;
                uint64_t mtype_off = 0;
                int mhas_type = 0;
                dwarf_member_meta(m, &mname, &mnlen, &mtype_off, &mhas_type);
                if (mname)
                    buf_str_field(out, "name", mname, mnlen, &mf);
                buf_dec_field(out, "kind", m->is_enumerator ? 1 : 0, &mf);
                if (mhas_type) {
                    buf_reset(&tbuf);
                    dwarf_type_label_into(mtype_off, &tbuf, 0);
                    if (tbuf.len)
                        buf_str_field(out, "type", tbuf.data, tbuf.len, &mf);
                    else
                        buf_hex_field(out, "type_offset", mtype_off, &mf);
                }
                if (m->has_offset) buf_dec_field(out, "offset_bits", m->offset_bits, &mf);
                if (m->has_const) {
                    buf_key(out, "value", &mf);
                    buf_i64(out, m->const_value);
                }
                emit_dwarf_locations(out, &mf, m->loc, m->loc_len, m->has_loc,
                                     m->has_loc_addr, m->loc_addr, m->locs, m->nlocs);
                buf_ch(out, '}');
            }
            buf_ch(out, ']');
        }
        buf_ch(out, '}');
        rows++;
        i++;
    }
    buf_ch(out, ']');
    buf_key(out, "stop_reason", &first);
    buf_json_cstr(out, more ? "page_limit" : "end", more ? 10 : 3);
    if (more) {
        buf_lit(out, ",\"next_cursor\":\"");
        buf_hex(out, next);
        buf_ch(out, '"');
    }
    buf_ch(out, '}');
    free(tbuf.data);
    return AN_OK;
}

static const RexDwarfLoc *dwarf_find_loc_at(const RexDwarfLoc *locs, size_t nlocs, uint64_t va)
{
    const RexDwarfLoc *best = NULL;
    uint64_t best_span = UINT64_MAX;
    for (size_t i = 0; i < nlocs; ++i) {
        const RexDwarfLoc *l = &locs[i];
        if (l->high <= l->low)
            continue;
        if (va < l->low || va >= l->high)
            continue;
        uint64_t span = l->high - l->low;
        if (!best || span < best_span) {
            best = l;
            best_span = span;
        }
    }
    return best;
}

static int dwarf_emit_current_location(Buf *out, int *first, uint64_t va,
                                       const uint8_t *loc, size_t loc_len,
                                       int has_loc, int has_addr, uint64_t addr,
                                       const RexDwarfLoc *locs, size_t nlocs)
{
    int active = 0;
    const char *lk = NULL;
    Buf lb = {0};
    if (nlocs) {
        const RexDwarfLoc *l = dwarf_find_loc_at(locs, nlocs, va);
        if (l) {
            if (l->has_addr)
                dwarf_format_expr_common(NULL, 0, 1, l->addr, &lk, &lb);
            else if (l->has_expr)
                dwarf_format_expr_common(l->expr, l->expr_len, 0, 0, &lk, &lb);
            active = 1;
        }
    } else if (has_loc && loc_len) {
        if (dwarf_format_expr_common(loc, loc_len, has_addr, addr, &lk, &lb))
            active = 1;
    }
    if (active && lk) {
        buf_key(out, "location_kind", first);
        buf_json_cstr(out, lk, strlen(lk));
        buf_key(out, "location", first);
        buf_json_str(out, lb.data, lb.len);
    }
    free(lb.data);
    if (nlocs)
        emit_dwarf_locations(out, first, NULL, 0, 0, 0, 0, locs, nlocs);
    return active;
}

static void emit_dwarf_type_field(Buf *out, int *first, int has_type, uint64_t type_off)
{
    if (!has_type)
        return;
    Buf tb = {0};
    dwarf_type_label_into(type_off, &tb, 0);
    if (tb.len)
        buf_str_field(out, "type", tb.data, tb.len, first);
    else
        buf_hex_field(out, "type_offset", type_off, first);
    free(tb.data);
}

static uint64_t dwarf_inline_span_at(const RexDwarfType *t, uint64_t va)
{
    if (t->has_low_pc && t->high_pc > t->low_pc
        && va >= t->low_pc && va < t->high_pc)
        return t->high_pc - t->low_pc;
    uint64_t best = UINT64_MAX;
    for (size_t i = 0; i < t->nranges; ++i) {
        if (va >= t->ranges[i].low && va < t->ranges[i].high) {
            uint64_t span = t->ranges[i].high - t->ranges[i].low;
            if (span < best) best = span;
        }
    }
    return best;
}

static int emit_inline_query(Buf *out, uint64_t va)
{
    ensure_dwarf_loaded();
    const RexDwarfType *sub = dwarf_subprogram_at(va);
    const RexDwarfType *inlines[128];
    size_t ninlines = 0;
    for (size_t i = 0; i < G.ndtypes && ninlines < 128; ++i) {
        const RexDwarfType *t = &G.dtypes[i];
        if (t->tag != 0x1d)
            continue;
        if (dwarf_type_covers(t, va))
            inlines[ninlines++] = t;
    }
    for (size_t i = 1; i < ninlines; ++i) {
        const RexDwarfType *key = inlines[i];
        uint64_t ks = dwarf_inline_span_at(key, va);
        size_t j = i;
        while (j > 0 && dwarf_inline_span_at(inlines[j - 1], va) > ks) {
            inlines[j] = inlines[j - 1];
            j--;
        }
        inlines[j] = key;
    }
    buf_ch(out, '{');
    int first = 1;
    buf_dec_field(out, "schema_version", 1, &first);
    buf_hex_field(out, "va", va, &first);
    if (sub) {
        const RexDwarfType *sm = dwarf_metadata_type(sub);
        if (sm && sm->has_name) {
            buf_key(out, "function", &first);
            buf_json_str(out, sm->name, sm->name_len);
        }
    }
    buf_bool_field(out, "found", ninlines > 0, &first);
    buf_key(out, "frames", &first);
    buf_ch(out, '[');
    for (size_t fi = 0; fi < ninlines; ++fi) {
        const RexDwarfType *t = inlines[fi];
        const RexDwarfType *meta = dwarf_metadata_type(t);
        if (fi) buf_ch(out, ',');
        buf_ch(out, '{');
        int f = 1;
        if (meta && meta->has_name) {
            buf_key(out, "name", &f);
            buf_json_str(out, meta->name, meta->name_len);
        }
        buf_hex_field(out, "offset", t->die_off, &f);
        if (t->has_low_pc) {
            buf_hex_field(out, "low_pc", t->low_pc, &f);
            if (t->high_pc > t->low_pc)
                buf_hex_field(out, "high_pc", t->high_pc, &f);
        }
        if (t->nranges) {
            buf_key(out, "ranges", &f);
            buf_ch(out, '[');
            for (size_t ri = 0; ri < t->nranges; ++ri) {
                if (ri) buf_ch(out, ',');
                buf_ch(out, '{');
                int rf = 1;
                buf_hex_field(out, "low", t->ranges[ri].low, &rf);
                buf_hex_field(out, "high", t->ranges[ri].high, &rf);
                buf_ch(out, '}');
            }
            buf_ch(out, ']');
        }
        if (t->has_call_file) buf_dec_field(out, "call_file", t->call_file, &f);
        if (t->has_call_line) buf_dec_field(out, "call_line", t->call_line, &f);
        if (t->has_call_column) buf_dec_field(out, "call_column", t->call_column, &f);
        if (t->has_parent) {
            const RexDwarfType *pt = dwarf_type_by_off(t->parent_off);
            const RexDwarfType *pm = pt ? dwarf_metadata_type(pt) : NULL;
            if (pm && pm->has_name) {
                buf_key(out, "parent", &f);
                buf_json_str(out, pm->name, pm->name_len);
            }
        }
        const RexDwarfMember *members = t->nmembers ? t->members :
            (meta ? meta->members : NULL);
        size_t nmembers = t->nmembers ? t->nmembers : (meta ? meta->nmembers : 0);
        buf_key(out, "params", &f);
        buf_ch(out, '[');
        int pfirst = 1;
        for (size_t mi = 0; mi < nmembers; ++mi) {
            const RexDwarfMember *m = &members[mi];
            if (m->is_enumerator)
                continue;
            const uint8_t *mname = NULL;
            size_t mnlen = 0;
            uint64_t mtype_off = 0;
            int mhas_type = 0;
            dwarf_member_meta(m, &mname, &mnlen, &mtype_off, &mhas_type);
            if (!pfirst) buf_ch(out, ',');
            pfirst = 0;
            buf_ch(out, '{');
            int mf = 1;
            if (mname) {
                buf_key(out, "name", &mf);
                buf_json_str(out, mname, mnlen);
            }
            emit_dwarf_type_field(out, &mf, mhas_type, mtype_off);
            int active = dwarf_emit_current_location(out, &mf, va,
                m->loc, m->loc_len, m->has_loc, m->has_loc_addr, m->loc_addr,
                m->locs, m->nlocs);
            buf_bool_field(out, "in_scope", active, &mf);
            buf_ch(out, '}');
        }
        buf_ch(out, ']');
        buf_key(out, "variables", &f);
        buf_ch(out, '[');
        int vfirst = 1;
        for (size_t di = 0; di < G.ndtypes; ++di) {
            const RexDwarfType *v = &G.dtypes[di];
            if (v->tag != 0x34 || !v->has_parent || v->parent_off != t->die_off)
                continue;
            const RexDwarfType *vm = dwarf_metadata_type(v);
            if (!vfirst) buf_ch(out, ',');
            vfirst = 0;
            buf_ch(out, '{');
            int vf = 1;
            if (vm && vm->has_name) {
                buf_key(out, "name", &vf);
                buf_json_str(out, vm->name, vm->name_len);
            }
            buf_hex_field(out, "offset", v->die_off, &vf);
            if (v->has_decl_file) buf_dec_field(out, "decl_file", v->decl_file, &vf);
            if (v->has_decl_line) buf_dec_field(out, "decl_line", v->decl_line, &vf);
            if (vm && vm->has_type)
                emit_dwarf_type_field(out, &vf, 1, vm->type_off);
            int active = dwarf_emit_current_location(out, &vf, va,
                v->loc, v->loc_len, v->has_loc, v->has_loc_addr, v->loc_addr,
                v->locs, v->nlocs);
            buf_bool_field(out, "in_scope", active, &vf);
            buf_ch(out, '}');
        }
        buf_ch(out, ']');
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_ch(out, '}');
    return AN_OK;
}
