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

static int dabbrev_parse(uint64_t off, DAbbrevTable *t)
{
    memset(t, 0, sizeof *t);
    DbgBlob sec = {0};
    if (!dbg_section(".debug_abbrev", &sec) || off >= sec.size)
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

static void dwarf_type_add_member(uint32_t ti, const DInfoValue *name,
                                  uint64_t type_off, int has_type,
                                  int64_t off_bits, int has_off,
                                  int64_t cval, int has_const, int enumerator)
{
    if (ti == UINT32_MAX || ti >= G.ndtypes)
        return;
    RexDwarfType *t = &G.dtypes[ti];
    if (t->nmembers == t->capmembers) {
        size_t nc = t->capmembers ? t->capmembers * 2 : 8;
        RexDwarfMember *next = realloc(t->members, nc * sizeof *next);
        if (!next) return;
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
                             uint64_t debug_info_off)
{
    DAbbrevTable tab;
    if (!dabbrev_parse(abbrev_off, &tab)) {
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
        DInfoValue call_file = {0}, call_line = {0}, call_column = {0};
        int have_byte_size = 0, have_type = 0, have_data_member = 0;
        int have_bit_offset = 0, have_const = 0, have_low_pc = 0, have_high_pc = 0;
        int have_origin = 0, have_location = 0, have_decl_file = 0, have_decl_line = 0;
        int have_ranges = 0, ranges_is_index = 0, have_rnglists_base = 0;
        int have_call_file = 0, have_call_line = 0, have_call_column = 0;
        for (size_t ai = 0; ai < ab->nattrs; ++ai) {
            DInfoValue v;
            if (!dinfo_read_attr(&ctx, &p, unit_end, &ab->attrs[ai], &v)) {
                p = unit_end;
                break;
            }
            uint64_t an = ab->attrs[ai].name;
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
            case 0x02: location = v; have_location = 1; break;
            case 0x3a: decl_file = v; have_decl_file = 1; break;
            case 0x3b: decl_line = v; have_decl_line = 1; break;
            case 0x55:
                ranges_val = v; have_ranges = 1;
                ranges_is_index = ab->attrs[ai].form == 0x23;
                break;
            case 0x74: rnglists_base_val = v; have_rnglists_base = 1; break;
            case 0x57: call_column = v; have_call_column = 1; break;
            case 0x58: call_file = v; have_call_file = 1; break;
            case 0x59: call_line = v; have_call_line = 1; break;
            default: break;
            }
        }
        if (p >= unit_end && first)
            break;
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
                if (have_location && location.is_block && location.block_len) {
                    t->loc = location.block;
                    t->loc_len = location.block_len;
                    t->has_loc = 1;
                    if (location.block_len >= 1 + addr_size && location.block[0] == 0x03) {
                        uint64_t a = 0;
                        for (unsigned b = 0; b < addr_size && b < 8; ++b)
                            a |= (uint64_t)location.block[1 + b] << (b * 8);
                        t->loc_addr = a;
                        t->has_loc_addr = 1;
                    } else if (location.block[0] == 0xa1) {
                        const uint8_t *lp = location.block + 1;
                        uint64_t idx = 0, a = 0;
                        if (read_uleb(&lp, location.block + location.block_len, &idx)
                            && dinfo_read_addrx(&ctx, idx, &a)) {
                            t->loc_addr = a;
                            t->has_loc_addr = 1;
                        }
                    }
                }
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
                if (tag == 0x1d) {
                    for (size_t k = depth; k > 0; --k) {
                        if (stack[k - 1].tag == 0x2e && stack[k - 1].type_idx >= 0) {
                            t->parent_off = stack[k - 1].die_off;
                            t->has_parent = 1;
                            break;
                        }
                    }
                }
            }
        }
        if ((tag == 0x0d || tag == 0x28 || tag == 0x05) && depth > 0
            && !(tag == 0x05 && !name.is_str && !have_type)) {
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
            dwarf_type_add_member((uint32_t)parent, &name,
                                  typeval.ref_off, have_type && typeval.is_ref,
                                  off_bits, has_off,
                                  (int64_t)const_val.u, have_const || tag == 0x28,
                                  tag == 0x28);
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

static void ensure_dwarf_loaded(void)
{
    if (G.dwarf_loaded)
        return;
    G.dwarf_loaded = 1;
    G.dwarf_valid = 0;
    DbgBlob di = {0}, ss = {0}, lss = {0}, sos = {0}, ads = {0};
    DbgBlob rng = {0}, rngl = {0}, loc = {0}, locl = {0};
    if (!dbg_section(".debug_info", &di) || di.size == 0)
        return;
    dbg_section(".debug_str", &ss);
    dbg_section(".debug_line_str", &lss);
    dbg_section(".debug_str_offsets", &sos);
    dbg_section(".debug_addr", &ads);
    dbg_section(".debug_ranges", &rng);
    dbg_section(".debug_rnglists", &rngl);
    dbg_section(".debug_loc", &loc);
    dbg_section(".debug_loclists", &locl);
    const uint8_t *strsec = ss.data, *linesec = lss.data;
    const uint8_t *stroffsec = sos.data, *addrsec = ads.data;
    size_t strsz = ss.size, linesz = lss.size;
    size_t stroffsz = sos.size, addrsz = ads.size;
    const uint8_t *base = di.data;
    const uint8_t *end = base + di.size;
    const uint8_t *p = base;
    uint32_t cu_idx = 0;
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
        if (version >= 5 && unit_type != 1 && unit_type != 3) {
            p = unit_end;
            continue;
        }
        if (p + offset_size > unit_end) { p = unit_end; continue; }
        uint64_t abbrev_off = offset_size == 8 ? rex_rd64(p) : rex_rd32(p);
        p += offset_size;
        if (version <= 4) {
            if (p >= unit_end) { p = unit_end; continue; }
            addr_size = *p++;
        }
        uint64_t cu_file_off = di.file_off + (uint64_t)(unit - di.data);
        dwarf_parse_unit(p, unit_end, di.data,
                         offset_size, version, addr_size,
                         abbrev_off, cu_file_off, cu_idx,
                         strsec, strsz, linesec, linesz,
                         stroffsec, stroffsz, addrsec, addrsz,
                         rng.data, rng.size, rngl.data, rngl.size,
                         loc.data, loc.size, locl.data, locl.size,
                         di.file_off);
        cu_idx++;
        p = unit_end;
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

static int dwarf_format_location(const RexDwarfType *t, const char **kind_out, Buf *b)
{
    if (!t->has_loc || !t->loc_len)
        return 0;
    const uint8_t *p = t->loc;
    const uint8_t *end = p + t->loc_len;
    if (t->has_loc_addr) {
        *kind_out = "address";
        buf_hex(b, t->loc_addr);
        return 1;
    }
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
    static const char hx[] = "0123456789abcdef";
    *kind_out = "expr";
    size_t n = t->loc_len < 64 ? t->loc_len : 64;
    for (size_t i = 0; i < n; ++i) {
        buf_ch(b, hx[t->loc[i] >> 4]);
        buf_ch(b, hx[t->loc[i] & 15]);
    }
    return 1;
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
        if (t->has_loc) {
            const char *lk = NULL;
            Buf lb = {0};
            if (dwarf_format_location(t, &lk, &lb) && lk) {
                buf_key(out, "location_kind", &tf);
                buf_json_cstr(out, lk, strlen(lk));
                buf_key(out, "location", &tf);
                buf_json_str(out, lb.data, lb.len);
            }
            free(lb.data);
        }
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
                if (m->name)
                    buf_str_field(out, "name", m->name, m->name_len, &mf);
                buf_dec_field(out, "kind", m->is_enumerator ? 1 : 0, &mf);
                if (m->has_type) {
                    buf_reset(&tbuf);
                    dwarf_type_label_into(m->type_off, &tbuf, 0);
                    if (tbuf.len)
                        buf_str_field(out, "type", tbuf.data, tbuf.len, &mf);
                    else
                        buf_hex_field(out, "type_offset", m->type_off, &mf);
                }
                if (m->has_offset) buf_dec_field(out, "offset_bits", m->offset_bits, &mf);
                if (m->has_const) {
                    buf_key(out, "value", &mf);
                    buf_i64(out, m->const_value);
                }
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
