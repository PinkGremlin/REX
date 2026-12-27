/* .eh_frame / .eh_frame_hdr and function discovery                         */

typedef struct {
    const uint8_t *base;
    const uint8_t *end;
    uint64_t base_off;
    uint64_t base_va;
    uint64_t datarel;
} EhCtx;

static int read_uleb(const uint8_t **pp, const uint8_t *end, uint64_t *out)
{
    const uint8_t *p = *pp;
    uint64_t v = 0;
    unsigned shift = 0;
    while (p < end && shift < 64) {
        uint8_t b = *p++;
        v |= (uint64_t)(b & 0x7f) << shift;
        if (!(b & 0x80)) {
            *pp = p;
            *out = v;
            return 1;
        }
        shift += 7;
    }
    return 0;
}

static int read_sleb(const uint8_t **pp, const uint8_t *end, int64_t *out)
{
    const uint8_t *p = *pp;
    uint64_t v = 0;
    unsigned shift = 0;
    uint8_t b = 0;
    while (p < end && shift < 64) {
        b = *p++;
        v |= (uint64_t)(b & 0x7f) << shift;
        shift += 7;
        if (!(b & 0x80)) {
            if (shift < 64 && (b & 0x40))
                v |= (~0ull) << shift;
            *pp = p;
            *out = (int64_t)v;
            return 1;
        }
    }
    return 0;
}

/* Read a DW_EH_PE_* encoded value. `pp` points into ctx->base. */
static int read_encoded(const EhCtx *ctx, const uint8_t **pp, uint8_t enc, uint64_t *out)
{
    if (out) *out = 0;
    if (enc == 0xff)
        return 0;
    const uint8_t *p = *pp;
    uint64_t field_off = ctx->base_off + (uint64_t)(p - ctx->base);
    uint64_t field_va = ctx->base_va + (uint64_t)(p - ctx->base);
    uint8_t fmt = enc & 0x0f;
    uint8_t app = enc & 0x70;
    uint64_t v = 0;
    int is_signed = 0;
    switch (fmt) {
    case 0x00: /* absptr */
        if (p + 8 > ctx->end) return 0;
        v = rex_rd64(p);
        p += 8;
        break;
    case 0x01: /* uleb128 */
        if (!read_uleb(&p, ctx->end, &v)) return 0;
        break;
    case 0x02: /* udata2 */
        if (p + 2 > ctx->end) return 0;
        v = rex_rd16(p); p += 2; break;
    case 0x03: /* udata4 */
        if (p + 4 > ctx->end) return 0;
        v = rex_rd32(p); p += 4; break;
    case 0x04: /* udata8 */
        if (p + 8 > ctx->end) return 0;
        v = rex_rd64(p); p += 8; break;
    case 0x09: { /* sleb128 */
        int64_t sv = 0;
        if (!read_sleb(&p, ctx->end, &sv)) return 0;
        v = (uint64_t)sv;
        is_signed = 1;
        break;
    }
    case 0x0a: /* sdata2 */
        if (p + 2 > ctx->end) return 0;
        v = (uint64_t)(int64_t)(int16_t)rex_rd16(p); p += 2; is_signed = 1; break;
    case 0x0b: /* sdata4 */
        if (p + 4 > ctx->end) return 0;
        v = (uint64_t)(int64_t)(int32_t)rex_rd32(p); p += 4; is_signed = 1; break;
    case 0x0c: /* sdata8 */
        if (p + 8 > ctx->end) return 0;
        v = rex_rd64(p); p += 8; is_signed = 1; break;
    default:
        return 0;
    }
    (void)is_signed;
    switch (app) {
    case 0x00: break;
    case 0x10: v += field_va; break;       /* pcrel */
    case 0x20: break;                       /* textrel: best effort absolute */
    case 0x30: v += ctx->datarel; break;    /* datarel */
    case 0x40: v += ctx->base_va; break;    /* funcrel */
    default: return 0;
    }
    if (enc & 0x80) {
        uint64_t off = 0, avail = 0;
        if (!va_to_file(v, &off, &avail) || avail < 8)
            return 0;
        v = rex_rd64(G.map + off);
    }
    *pp = p;
    if (out) *out = v;
    (void)field_off;
    return 1;
}

static int parse_cie(const EhCtx *ctx, uint64_t cie_off, RexFde *out)
{
    if (cie_off < ctx->base_off || cie_off >= ctx->base_off + (uint64_t)(ctx->end - ctx->base))
        return 0;
    const uint8_t *p = ctx->base + (cie_off - ctx->base_off);
    const uint8_t *end = ctx->end;
    if (p + 4 > end)
        return 0;
    uint64_t len = rex_rd32(p);
    p += 4;
    if (len == 0xffffffffu) {
        if (p + 8 > end) return 0;
        len = rex_rd64(p);
        p += 8;
    }
    if (len == 0 || len > (uint64_t)(end - p))
        return 0;
    const uint8_t *content_end = p + len;
    if (p + 4 > content_end)
        return 0;
    uint32_t cie_id = rex_rd32(p);
    p += 4;
    if (cie_id != 0)
        return 0;
    if (p >= content_end)
        return 0;
    RexFde cie;
    memset(&cie, 0, sizeof cie);
    cie.fde_off = cie_off;
    cie.cie_off = (uint32_t)cie_off;
    cie.cie_version = *p++;
    const uint8_t *aug = p;
    while (p < content_end && *p) p++;
    if (p >= content_end)
        return 0;
    size_t aug_len = (size_t)(p - aug);
    p++;
    if (!read_uleb(&p, content_end, &cie.code_align))
        return 0;
    if (!read_sleb(&p, content_end, &cie.data_align))
        return 0;
    if (cie.cie_version == 1) {
        if (p >= content_end) return 0;
        cie.ra_reg = *p++;
    } else {
        if (!read_uleb(&p, content_end, &cie.ra_reg))
            return 0;
    }
    if (aug_len > 0 && aug[0] == 'z') {
        cie.has_augmentation = 1;
        cie.aug_z = 1;
        uint64_t alen = 0;
        if (!read_uleb(&p, content_end, &alen))
            return 0;
        if (alen > (uint64_t)(content_end - p))
            return 0;
        const uint8_t *aug_end = p + alen;
        for (size_t i = 1; i < aug_len; ++i) {
            char c = (char)aug[i];
            if (c == 'R') {
                if (p >= aug_end) return 0;
                cie.fde_enc = *p++;
                cie.aug_r = 1;
            } else if (c == 'L') {
                if (p >= aug_end) return 0;
                cie.lsda_enc = *p++;
                cie.aug_l = 1;
            } else if (c == 'P') {
                if (p >= aug_end) return 0;
                uint8_t enc = *p++;
                uint64_t pv = 0;
                if (!read_encoded(ctx, &p, enc, &pv))
                    return 0;
                cie.personality = pv;
                cie.aug_p = 1;
            } else if (c == 'S') {
                cie.signal_frame = 1;
                cie.aug_s = 1;
            } else if (c == 'B') {
                /* AArch64 B-key; no inline data. */
            } else {
                /* Unknown augmentation: jump to declared end. */
                p = aug_end;
                break;
            }
        }
        p = aug_end;
    }
    *out = cie;
    return 1;
}

static int parse_fde(const EhCtx *ctx, uint64_t fde_off, RexFde *out)
{
    if (fde_off < ctx->base_off || fde_off >= ctx->base_off + (uint64_t)(ctx->end - ctx->base))
        return 0;
    const uint8_t *p = ctx->base + (fde_off - ctx->base_off);
    const uint8_t *end = ctx->end;
    if (p + 4 > end)
        return 0;
    uint64_t len = rex_rd32(p);
    uint64_t header_len = 4;
    p += 4;
    if (len == 0xffffffffu) {
        if (p + 8 > end) return 0;
        len = rex_rd64(p);
        p += 8;
        header_len += 8;
    }
    if (len == 0 || len > (uint64_t)(end - p))
        return 0;
    const uint8_t *content_end = p + len;
    if (p + 4 > content_end)
        return 0;
    uint64_t cie_ptr_field = fde_off + header_len;
    uint32_t cie_ptr = rex_rd32(p);
    p += 4;
    if (cie_ptr == 0)
        return 0; /* CIE, not FDE */
    uint64_t cie_off = cie_ptr_field - cie_ptr;
    RexFde cie;
    if (!parse_cie(ctx, cie_off, &cie))
        return 0;
    uint64_t start = 0, range = 0;
    if (!read_encoded(ctx, &p, cie.fde_enc, &start))
        return 0;
    if (!read_encoded(ctx, &p, cie.fde_enc & 0x0f, &range))
        return 0;
    uint64_t lsda = 0;
    int has_lsda = 0;
    if (cie.aug_z) {
        uint64_t alen = 0;
        if (!read_uleb(&p, content_end, &alen))
            return 0;
        if (alen > (uint64_t)(content_end - p))
            return 0;
        const uint8_t *aug_end = p + alen;
        if (cie.aug_l) {
            if (!read_encoded(ctx, &p, cie.lsda_enc, &lsda))
                return 0;
            has_lsda = lsda != 0;
        }
        p = aug_end;
    }
    (void)p;
    RexFde f = cie;
    f.start = start;
    f.end = (range > UINT64_MAX - start) ? UINT64_MAX : start + range;
    f.fde_off = fde_off;
    f.lsda = lsda;
    f.has_lsda = (uint8_t)has_lsda;
    f.start = start;
    *out = f;
    return 1;
}

static int ensure_eh_layout(void)
{
    if (G.eh_hdr.loaded)
        return G.eh_hdr.valid;
    G.eh_hdr.loaded = 1;
    G.eh_hdr.valid = 0;
    const RexSec *ehs = find_section_name(".eh_frame");
    if (ehs && ehs->off <= G.size && ehs->size <= G.size - ehs->off) {
        G.eh_hdr.eh_off = ehs->off;
        G.eh_hdr.eh_addr = ehs->addr;
        G.eh_hdr.eh_size = ehs->size;
    }
    const RexSec *hs = find_section_name(".eh_frame_hdr");
    if (hs && hs->off <= G.size && hs->size <= G.size - hs->off) {
        G.eh_hdr.hdr_off = hs->off;
        G.eh_hdr.hdr_addr = hs->addr;
        G.eh_hdr.hdr_size = hs->size;
    } else {
        load_phdrs();
        if (G.ph_valid) {
            for (uint32_t i = 0; i < G.phnum; ++i) {
                const RexPhdr *p = &G.phdrs[i];
                if (p->type == 0x6474e550u && p->filesz >= 4 && p->off <= G.size
                    && p->filesz <= G.size - p->off) {
                    G.eh_hdr.hdr_off = p->off;
                    G.eh_hdr.hdr_addr = p->vaddr;
                    G.eh_hdr.hdr_size = p->filesz;
                    break;
                }
            }
        }
    }
    if (G.eh_hdr.hdr_size >= 4) {
        EhCtx ctx = {
            .base = G.map + G.eh_hdr.hdr_off,
            .end = G.map + G.eh_hdr.hdr_off + G.eh_hdr.hdr_size,
            .base_off = G.eh_hdr.hdr_off,
            .base_va = G.eh_hdr.hdr_addr,
            .datarel = G.eh_hdr.hdr_addr,
        };
        const uint8_t *p = ctx.base;
        G.eh_hdr.hdr_version = *p++;
        G.eh_hdr.eh_ptr_enc = *p++;
        G.eh_hdr.fde_count_enc = *p++;
        G.eh_hdr.table_enc = *p++;
        uint64_t eh_ptr = 0, count = 0;
        if (G.eh_hdr.hdr_version == 1
            && read_encoded(&ctx, &p, G.eh_hdr.eh_ptr_enc, &eh_ptr)
            && read_encoded(&ctx, &p, G.eh_hdr.fde_count_enc, &count)) {
            G.eh_hdr.eh_frame_ptr = eh_ptr;
            G.eh_hdr.count = count;
            G.eh_hdr.table_off = (uint64_t)(p - G.map);
            uint8_t fmt = G.eh_hdr.table_enc & 0x0f;
            uint8_t fsz = fmt == 0 ? 8 : fmt == 2 || fmt == 0x0a ? 2 :
                          fmt == 3 || fmt == 0x0b ? 4 :
                          fmt == 4 || fmt == 0x0c ? 8 : 0;
            if (fsz && !(G.eh_hdr.table_enc & 0x80)) {
                G.eh_hdr.table_entry_size = (uint64_t)fsz * 2;
                uint64_t need = count * G.eh_hdr.table_entry_size;
                if (!(count > UINT64_MAX / G.eh_hdr.table_entry_size)
                    && (uint64_t)(ctx.end - p) >= need)
                    G.eh_hdr.valid = 1;
                else
                    G.eh_hdr.table_entry_size = 0;
            } else if (fmt == 1 || fmt == 9) {
                /* Variable-width table: allocate decoded arrays. */
                if (count <= 5000000u) {
                    uint64_t *starts = count ? malloc((size_t)count * sizeof *starts) : NULL;
                    uint64_t *fvas = count ? malloc((size_t)count * sizeof *fvas) : NULL;
                    if (count == 0 || (starts && fvas)) {
                        int ok = 1;
                        for (uint64_t i = 0; i < count; ++i) {
                            uint64_t s = 0, fv = 0;
                            if (!read_encoded(&ctx, &p, G.eh_hdr.table_enc, &s)
                                || !read_encoded(&ctx, &p, G.eh_hdr.table_enc, &fv)) {
                                ok = 0;
                                break;
                            }
                            starts[i] = s;
                            fvas[i] = fv;
                        }
                        if (ok) {
                            G.eh_hdr.starts = starts;
                            G.eh_hdr.fde_vas = fvas;
                            G.eh_hdr.valid = 2;
                        } else {
                            free(starts);
                            free(fvas);
                        }
                    }
                }
            }
            if (!G.eh_hdr.eh_size && eh_ptr) {
                uint64_t eo = 0, avail = 0;
                if (va_to_file(eh_ptr, &eo, &avail) && avail > 0) {
                    G.eh_hdr.eh_off = eo;
                    G.eh_hdr.eh_addr = eh_ptr;
                    G.eh_hdr.eh_size = avail;
                }
            }
        }
    }
    if (!G.eh_hdr.eh_off) {
        /* If no .eh_frame section, try eh_frame_ptr from the header. */
        if (G.eh_hdr.valid && G.eh_hdr.eh_frame_ptr) {
            uint64_t eo = 0, avail = 0;
            if (va_to_file(G.eh_hdr.eh_frame_ptr, &eo, &avail)) {
                G.eh_hdr.eh_off = eo;
                G.eh_hdr.eh_addr = G.eh_hdr.eh_frame_ptr;
                G.eh_hdr.eh_size = avail;
            }
        }
    }
    return G.eh_hdr.valid || G.eh_hdr.eh_off != 0;
}

static EhCtx eh_ctx(void)
{
    EhCtx ctx = {
        .base = G.map + G.eh_hdr.eh_off,
        .end = G.map + G.eh_hdr.eh_off + G.eh_hdr.eh_size,
        .base_off = G.eh_hdr.eh_off,
        .base_va = G.eh_hdr.eh_addr,
        .datarel = G.eh_hdr.valid ? G.eh_hdr.hdr_addr : G.eh_hdr.eh_addr,
    };
    return ctx;
}

static int fde_compare(const void *a, const void *b)
{
    const RexFde *fa = a, *fb = b;
    if (fa->start < fb->start) return -1;
    if (fa->start > fb->start) return 1;
    return 0;
}

static void ensure_fdes_loaded(void)
{
    if (G.fdes_loaded)
        return;
    G.fdes_loaded = 1;
    G.fdes_valid = 0;
    ensure_eh_layout();
    if (!G.eh_hdr.eh_off || !G.eh_hdr.eh_size)
        return;
    EhCtx ctx = eh_ctx();
    const uint8_t *p = ctx.base;
    const uint8_t *end = ctx.end;
    uint64_t off = ctx.base_off;
    size_t cap = 0;
    while (p + 4 <= end) {
        uint64_t len = rex_rd32(p);
        uint64_t hdr = 4;
        p += 4;
        if (len == 0)
            break;
        if (len == 0xffffffffu) {
            if (p + 8 > end) break;
            len = rex_rd64(p);
            p += 8;
            hdr += 8;
        }
        if (len > (uint64_t)(end - p))
            break;
        const uint8_t *content_end = p + len;
        if (p + 4 > content_end)
            break;
        uint32_t cie_id = rex_rd32(p);
        if (cie_id != 0) {
            RexFde f;
            if (parse_fde(&ctx, off, &f)) {
                if (f.start != 0 && f.end > f.start) {
                    if (G.nfdes == G.capfdes) {
                        size_t ncap = G.capfdes ? G.capfdes * 2 : 256;
                        RexFde *next = realloc(G.fdes, ncap * sizeof *next);
                        if (!next) break;
                        G.fdes = next;
                        G.capfdes = ncap;
                    }
                    G.fdes[G.nfdes++] = f;
                }
            }
        }
        p = content_end;
        off = ctx.base_off + (uint64_t)(p - ctx.base);
    }
    if (G.nfdes)
        qsort(G.fdes, G.nfdes, sizeof *G.fdes, fde_compare);
    G.fdes_valid = G.nfdes > 0;
}

static int fde_lookup_binary(uint64_t va, uint64_t *start, uint64_t *end)
{
    size_t lo = 0, hi = G.nfdes;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (G.fdes[mid].start <= va)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo == 0)
        return 0;
    const RexFde *f = &G.fdes[lo - 1];
    if (va < f->start || va >= f->end)
        return 0;
    if (start) *start = f->start;
    if (end) *end = f->end;
    return 1;
}

typedef struct {
    EhCtx ctx;
    const uint8_t *table;
    uint64_t entry_size;
} EhHdrTable;

static int eh_hdr_table_init(EhHdrTable *t)
{
    ensure_eh_layout();
    if (G.eh_hdr.valid == 1 && G.eh_hdr.table_entry_size) {
        t->ctx = (EhCtx){
            .base = G.map + G.eh_hdr.hdr_off,
            .end = G.map + G.eh_hdr.hdr_off + G.eh_hdr.hdr_size,
            .base_off = G.eh_hdr.hdr_off,
            .base_va = G.eh_hdr.hdr_addr,
            .datarel = G.eh_hdr.hdr_addr,
        };
        t->table = G.map + G.eh_hdr.table_off;
        t->entry_size = G.eh_hdr.table_entry_size;
        return 1;
    }
    if (G.eh_hdr.valid == 2 && G.eh_hdr.count) {
        t->table = NULL;
        t->entry_size = 0;
        t->ctx = eh_ctx();
        return 1;
    }
    return 0;
}

static int eh_hdr_entry(EhHdrTable *t, uint64_t idx, uint64_t *start, uint64_t *fde)
{
    if (idx >= G.eh_hdr.count)
        return 0;
    if (t->entry_size) {
        const uint8_t *p = t->table + idx * t->entry_size;
        if (G.eh_hdr.table_enc == 0x3b && t->entry_size == 8) {
            int32_t s = (int32_t)rex_rd32(p);
            int32_t f = (int32_t)rex_rd32(p + 4);
            if (start) *start = G.eh_hdr.hdr_addr + (uint64_t)(int64_t)s;
            if (fde) *fde = G.eh_hdr.hdr_addr + (uint64_t)(int64_t)f;
            return 1;
        }
        if (!read_encoded(&t->ctx, &p, G.eh_hdr.table_enc, start))
            return 0;
        if (fde && !read_encoded(&t->ctx, &p, G.eh_hdr.table_enc, fde))
            return 0;
        return 1;
    }
    if (start) *start = G.eh_hdr.starts[idx];
    if (fde) *fde = G.eh_hdr.fde_vas[idx];
    return 1;
}

static int eh_hdr_start_at(EhHdrTable *t, uint64_t idx, uint64_t *start)
{
    if (idx >= G.eh_hdr.count)
        return 0;
    if (t->entry_size && G.eh_hdr.table_enc == 0x3b && t->entry_size == 8) {
        int32_t s = (int32_t)rex_rd32(t->table + idx * 8);
        *start = G.eh_hdr.hdr_addr + (uint64_t)(int64_t)s;
        return 1;
    }
    return eh_hdr_entry(t, idx, start, NULL);
}

static int eh_hdr_has_start(EhHdrTable *t, uint64_t addr)
{
    uint64_t lo = 0, hi = G.eh_hdr.count;
    while (lo < hi) {
        uint64_t mid = lo + (hi - lo) / 2;
        uint64_t s = 0;
        if (!eh_hdr_start_at(t, mid, &s))
            return 0;
        if (s < addr) lo = mid + 1;
        else if (s > addr) hi = mid;
        else return 1;
    }
    return 0;
}

static int eh_hdr_find_le(EhHdrTable *t, uint64_t va, uint64_t *lo_out)
{
    /* Returns 1 when lo_out is the index of the last start <= va. */
    uint64_t lo = 0, hi = G.eh_hdr.count;
    while (lo < hi) {
        uint64_t mid = lo + (hi - lo) / 2;
        uint64_t s = 0;
        if (!eh_hdr_start_at(t, mid, &s))
            return 0;
        if (s <= va)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo == 0)
        return 0;
    *lo_out = lo - 1;
    return 1;
}

static int eh_lookup(uint64_t va, uint64_t *start, uint64_t *end)
{
    if (G.fdes_loaded)
        return fde_lookup_binary(va, start, end);
    ensure_eh_layout();
    EhHdrTable t;
    if (eh_hdr_table_init(&t) && G.eh_hdr.count) {
        uint64_t idx = 0;
        if (eh_hdr_find_le(&t, va, &idx)) {
            uint64_t fv = 0;
            if (eh_hdr_entry(&t, idx, NULL, &fv)) {
                uint64_t off = 0, avail = 0;
                if (va_to_file(fv, &off, &avail)) {
                    EhCtx ctx = eh_ctx();
                    RexFde f;
                    if (parse_fde(&ctx, off, &f) && f.start <= va && va < f.end) {
                        if (start) *start = f.start;
                        if (end) *end = f.end;
                        return 1;
                    }
                }
            }
        }
    }
    ensure_fdes_loaded();
    return fde_lookup_binary(va, start, end);
}

/* Find the next FDE start strictly greater than start, cheaply when possible. */
static int eh_next_start(uint64_t start, uint64_t *next)
{
    if (G.fdes_loaded) {
        if (!G.nfdes)
            return 0;
        size_t lo = 0, hi = G.nfdes;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (G.fdes[mid].start <= start) lo = mid + 1; else hi = mid;
        }
        if (lo < G.nfdes) { *next = G.fdes[lo].start; return 1; }
        return 0;
    }
    ensure_eh_layout();
    EhHdrTable t;
    if (!eh_hdr_table_init(&t) || !G.eh_hdr.count)
        return 0;
    uint64_t lo = 0, hi = G.eh_hdr.count;
    while (lo < hi) {
        uint64_t mid = lo + (hi - lo) / 2;
        uint64_t s = 0;
        if (!eh_hdr_entry(&t, mid, &s, NULL))
            return 0;
        if (s <= start)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo >= G.eh_hdr.count)
        return 0;
    return eh_hdr_entry(&t, lo, next, NULL);
}


/* LSDA / exception landing-pad parsing                                     */

typedef struct {
    uint64_t range_start;
    uint64_t range_end;
    uint64_t landing_pad;
    uint64_t action;
    int64_t type_index;
    uint8_t cleanup;
} LsdaEdge;

typedef struct {
    LsdaEdge *edges;
    size_t nedges, capedges;
    int truncated;
} LsdaInfo;

static void lsda_info_free(LsdaInfo *info)
{
    free(info->edges);
    memset(info, 0, sizeof *info);
}

static int eh_fde_start_lookup(uint64_t start, RexFde *out)
{
    if (G.fdes_loaded) {
        size_t lo = 0, hi = G.nfdes;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (G.fdes[mid].start < start) lo = mid + 1;
            else hi = mid;
        }
        if (lo < G.nfdes && G.fdes[lo].start == start) {
            if (out) *out = G.fdes[lo];
            return 1;
        }
        return 0;
    }
    ensure_eh_layout();
    EhHdrTable t;
    if (eh_hdr_table_init(&t) && G.eh_hdr.count) {
        uint64_t lo = 0, hi = G.eh_hdr.count;
        while (lo < hi) {
            uint64_t mid = lo + (hi - lo) / 2;
            uint64_t s = 0;
            if (!eh_hdr_start_at(&t, mid, &s))
                return 0;
            if (s < start) lo = mid + 1;
            else if (s > start) hi = mid;
            else {
                uint64_t fv = 0;
                if (!eh_hdr_entry(&t, mid, NULL, &fv))
                    return 0;
                uint64_t foff = 0, avail = 0;
                if (!va_to_file(fv, &foff, &avail))
                    return 0;
                EhCtx ctx = eh_ctx();
                RexFde f;
                if (!parse_fde(&ctx, foff, &f) || f.start != start)
                    return 0;
                if (out) *out = f;
                return 1;
            }
        }
        return 0;
    }
    ensure_fdes_loaded();
    size_t lo = 0, hi = G.nfdes;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (G.fdes[mid].start < start) lo = mid + 1;
        else hi = mid;
    }
    if (lo < G.nfdes && G.fdes[lo].start == start) {
        if (out) *out = G.fdes[lo];
        return 1;
    }
    return 0;
}

static int lsda_parse_for_fde(const RexFde *fde, LsdaInfo *out)
{
    memset(out, 0, sizeof *out);
    if (!fde || !fde->has_lsda || !fde->lsda)
        return 0;
    uint64_t off = 0, avail = 0;
    if (!va_to_file(fde->lsda, &off, &avail) || avail < 4)
        return 0;
    if (avail > 65536) avail = 65536;
    EhCtx ctx = {
        .base = G.map + off,
        .end = G.map + off + avail,
        .base_off = off,
        .base_va = fde->lsda,
        .datarel = G.eh_hdr.valid ? G.eh_hdr.hdr_addr : G.eh_hdr.eh_addr,
    };
    const uint8_t *p = ctx.base;
    const uint8_t *end = ctx.end;
    uint64_t lp_start = fde->start;
    uint8_t lp_enc = *p++;
    if (lp_enc != 0xff && !read_encoded(&ctx, &p, lp_enc, &lp_start))
        return 0;
    if (p >= end) return 0;
    uint8_t ttype_enc = *p++;
    if (ttype_enc != 0xff) {
        uint64_t toff = 0;
        if (!read_uleb(&p, end, &toff))
            return 0;
        (void)toff;
        /* Type-table base is (address after the ULEB) + toff; entries are
           stored backwards from that base by 1-based type index. */
    }
    if (p >= end) return 0;
    uint8_t call_enc = *p++;
    uint64_t cs_len = 0;
    if (!read_uleb(&p, end, &cs_len))
        return 0;
    if (cs_len > (uint64_t)(end - p))
        return 0;
    const uint8_t *cs = p;
    const uint8_t *cs_end = p + cs_len;
    const uint8_t *action_base = cs_end;
    uint8_t cheap_enc = call_enc & 0x0f;
    while (cs < cs_end && out->nedges < 64) {
        uint64_t so = 0, sl = 0, lpo = 0, action = 0;
        if (!read_encoded(&ctx, &cs, cheap_enc, &so)
            || !read_encoded(&ctx, &cs, cheap_enc, &sl)
            || !read_encoded(&ctx, &cs, cheap_enc, &lpo)
            || !read_uleb(&cs, cs_end, &action))
            break;
        if (!sl || so > (1ull << 32) || sl > (1ull << 32) || lpo > (1ull << 32))
            continue;
        uint64_t rs = lp_start + so;
        uint64_t re = rs + sl;
        if (re < rs) continue;
        uint64_t pad = lpo ? lp_start + lpo : 0;
        if (pad) {
            uint64_t po = 0, pa = 0;
            if (!va_to_file(pad, &po, &pa))
                pad = 0;
        }
        int64_t type_index = 0;
        int cleanup = action == 0;
        if (action > (uint64_t)(end - action_base)) {
            action = 0;
            cleanup = 1;
        }
        if (action) {
            const uint8_t *ar = action_base + (action - 1);
            for (int hop = 0; hop < 8 && ar >= ctx.base && ar < end; ++hop) {
                int64_t tf = 0, next_off = 0;
                if (!read_sleb(&ar, end, &tf))
                    break;
                if (hop == 0) type_index = tf;
                const uint8_t *noff_pos = ar;
                if (!read_sleb(&ar, end, &next_off))
                    break;
                if (next_off == 0)
                    break;
                const uint8_t *next = noff_pos + next_off;
                if (next < ctx.base || next >= end || next == noff_pos)
                    break;
                ar = next;
            }
        }
        if (out->nedges == out->capedges) {
            size_t nc = out->capedges ? out->capedges * 2 : 4;
            LsdaEdge *ne = realloc(out->edges, nc * sizeof *ne);
            if (!ne) { out->truncated = 1; break; }
            out->edges = ne;
            out->capedges = nc;
        }
        out->edges[out->nedges++] = (LsdaEdge){
            .range_start = rs,
            .range_end = re,
            .landing_pad = pad,
            .action = action,
            .type_index = type_index,
            .cleanup = (uint8_t)cleanup,
        };
    }
    if (cs < cs_end)
        out->truncated = 1;
    return out->nedges > 0;
}

/* Capstone analysis decoder                                                 */

static void cfg_reset_handle(void);
static void scan_reset_handle(void);

static int cfg_ensure_handle(void)
{
    if (G.cfg_ready && G.cfg_loaded_arch == G.arch
        && G.cfg_loaded_thumb == G.cfg_want_thumb)
        return 1;
    if (G.cfg_ready)
        cfg_reset_handle();
    int ca = 0, mode = 0;
    if (!capstone_mode_for_arch(G.arch, G.cfg_want_thumb, &ca, &mode))
        return 0;
    if (cs_open(ca, mode, &G.cfg_handle) != CS_ERR_OK)
        return 0;
    cs_option(G.cfg_handle, CS_OPT_DETAIL, CS_OPT_ON);
    G.cfg_insn = cs_malloc(G.cfg_handle);
    if (!G.cfg_insn) {
        cs_close(&G.cfg_handle);
        return 0;
    }
    G.cfg_loaded_arch = G.arch;
    G.cfg_loaded_thumb = G.cfg_want_thumb;
    G.cfg_ready = 1;
    return 1;
}

static void cfg_reset_handle(void)
{
    if (!G.cfg_ready)
        return;
    if (G.cfg_insn)
        cs_free(G.cfg_insn, 1);
    cs_close(&G.cfg_handle);
    G.cfg_insn = NULL;
    G.cfg_ready = 0;
    G.cfg_loaded_arch = 0;
    G.cfg_loaded_thumb = 0;
}

/* Detail-free decoder used by the linear executable sweep, which only needs
   instruction id/bytes to classify calls. */
static int scan_ensure_handle(void)
{
    if (G.scan_ready && G.scan_loaded_arch == G.arch
        && G.scan_loaded_thumb == G.scan_want_thumb)
        return 1;
    if (G.scan_ready)
        scan_reset_handle();
    int ca = 0, mode = 0;
    if (!capstone_mode_for_arch(G.arch, G.scan_want_thumb, &ca, &mode))
        return 0;
    if (cs_open(ca, mode, &G.scan_handle) != CS_ERR_OK)
        return 0;
    /* ARM/AArch64 call targets come from decoded immediate operands; x86
       direct calls are recognized from raw E8 bytes and keep the faster
       detail-free sweep path. */
    cs_option(G.scan_handle, CS_OPT_DETAIL, arch_is_x86() ? CS_OPT_OFF : CS_OPT_ON);
    G.scan_insn = cs_malloc(G.scan_handle);
    if (!G.scan_insn) {
        cs_close(&G.scan_handle);
        return 0;
    }
    G.scan_loaded_arch = G.arch;
    G.scan_loaded_thumb = G.scan_want_thumb;
    G.scan_ready = 1;
    return 1;
}

static void scan_reset_handle(void)
{
    if (!G.scan_ready)
        return;
    if (G.scan_insn)
        cs_free(G.scan_insn, 1);
    cs_close(&G.scan_handle);
    G.scan_insn = NULL;
    G.scan_ready = 0;
    G.scan_loaded_arch = 0;
    G.scan_loaded_thumb = 0;
}

/* PLT stubs resolved through relocation sections                            */

typedef struct {
    uint64_t got;
    const uint8_t *name;
    size_t name_len;
} PltRel;

static void plt_add(uint64_t stub, uint64_t got, const uint8_t *name, size_t name_len)
{
    if (G.nplts == G.capplts) {
        size_t ncap = G.capplts ? G.capplts * 2 : 64;
        RexPlt *next = realloc(G.plts, ncap * sizeof *next);
        if (!next)
            return;
        G.plts = next;
        G.capplts = ncap;
    }
    G.plts[G.nplts++] = (RexPlt){ stub, got, name, name_len, 0 };
}

static int plt_compare(const void *a, const void *b)
{
    const RexPlt *pa = a, *pb = b;
    if (pa->stub < pb->stub) return -1;
    if (pa->stub > pb->stub) return 1;
    return 0;
}

static int plt_rel_compare(const void *a, const void *b)
{
    const PltRel *ra = a, *rb = b;
    if (ra->got < rb->got) return -1;
    if (ra->got > rb->got) return 1;
    return 0;
}

static const PltRel *plt_rel_find(const PltRel *rels, size_t nrels, uint64_t got)
{
    size_t lo = 0, hi = nrels;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (rels[mid].got < got) lo = mid + 1; else hi = mid;
    }
    if (lo < nrels && rels[lo].got == got)
        return &rels[lo];
    return NULL;
}

static void load_plts(void)
{
    if (G.plts_loaded)
        return;
    G.plts_loaded = 1;
    PltRel *rels = NULL;
    size_t nrels = 0, caprels = 0;
    load_sections();
    if (G.sec_valid && G.secs) {
        for (size_t si = 0; si < G.shnum; ++si) {
            const RexSec *rs = &G.secs[si];
            if (rs->type != 4 && rs->type != 9)
                continue;
            int is_plt = 0;
            if (rs->name_len >= 4 && memcmp(rs->name, ".rel", 4) == 0) {
                for (size_t k = 0; k + 3 <= rs->name_len; ++k) {
                    if (memcmp(rs->name + k, "plt", 3) == 0) {
                        is_plt = 1;
                        break;
                    }
                }
            }
            if (!is_plt)
                continue;
            int rela = rs->type == 4;
            uint64_t esz = rela ? 24 : 16;
            if (rs->entsize != 0 && rs->entsize != esz)
                continue;
            if (rs->off > G.size || rs->size > G.size - rs->off || rs->size % esz)
                continue;
            const RexSec *symsec = NULL;
            const uint8_t *strtab = NULL;
            uint64_t strsz = 0, nsyms = 0;
            if (!symtab_for_reloc(rs, &symsec, &strtab, &strsz, &nsyms))
                continue;
            uint64_t n = rs->size / esz;
            for (uint64_t j = 0; j < n; ++j) {
                const uint8_t *p = G.map + rs->off + j * esz;
                uint64_t roff = rex_rd64(p);
                uint64_t info = rex_rd64(p + 8);
                uint32_t symidx = (uint32_t)(info >> 32);
                RexSym sym;
                if (!symbol_at(G.map + symsec->off, nsyms, symidx, &sym))
                    continue;
                const uint8_t *nm = NULL;
                size_t nl = 0;
                str_at(strtab, (size_t)strsz, sym.name_off, &nm, &nl);
                if (nl == 0)
                    continue;
                if (nrels == caprels) {
                    size_t nc = caprels ? caprels * 2 : 64;
                    PltRel *next = realloc(rels, nc * sizeof *next);
                    if (!next) break;
                    rels = next;
                    caprels = nc;
                }
                rels[nrels++] = (PltRel){ roff, nm, nl };
            }
        }
    }
    if (nrels == 0) {
        free(rels);
        return;
    }
    qsort(rels, nrels, sizeof *rels, plt_rel_compare);
    /* Standard PLT entries are either `jmp [rip+disp32]` (ff 25) or
       `endbr64; [bnd] jmp [rip+disp32]` (f3 0f 1e fa [f2] ff 25). The CET
       BND prefix f2 emitted by modern binutils/lld sits between endbr64 and
       the indirect jmp; skip it and record the entry start (endbr64), not
       the jmp byte, so call targets resolve to the right stub name. Scanning
       bytes avoids Capstone setup and covers .plt/.plt.sec/.plt.got. */
    for (size_t si = 0; si < G.shnum; ++si) {
        const RexSec *s = &G.secs[si];
        if (!(s->flags & 4) || s->size < 6 || s->off > G.size || s->size > G.size - s->off)
            continue;
        if (!(s->name_len >= 4 && memcmp(s->name, ".plt", 4) == 0))
            continue;
        const uint8_t *p = G.map + s->off;
        size_t n = (size_t)s->size;
        for (size_t i = 0; i + 6 <= n; ) {
            size_t jmp = n;
            if (i + 9 <= n && p[i] == 0xf3 && p[i + 1] == 0x0f && p[i + 2] == 0x1e
                && p[i + 3] == 0xfa) {
                if (p[i + 4] == 0xf2 && p[i + 5] == 0xff && p[i + 6] == 0x25)
                    jmp = i + 5;
                else if (p[i + 4] == 0xff && p[i + 5] == 0x25)
                    jmp = i + 4;
            } else if (p[i] == 0xf2 && i + 7 <= n && p[i + 1] == 0xff && p[i + 2] == 0x25) {
                jmp = i + 1;
            } else if (p[i] == 0xff && p[i + 1] == 0x25) {
                jmp = i;
            }
            if (jmp > n - 6) {
                i++;
                continue;
            }
            int32_t disp = (int32_t)rex_rd32(p + jmp + 2);
            uint64_t next_va = s->addr + jmp + 6;
            uint64_t got = next_va + (uint64_t)(int64_t)disp;
            const PltRel *rel = plt_rel_find(rels, nrels, got);
            if (rel) {
                plt_add(s->addr + i, got, rel->name, rel->name_len);
                i = jmp + 6;
            } else {
                i++;
            }
        }
    }
    free(rels);
    if (G.nplts) {
        qsort(G.plts, G.nplts, sizeof *G.plts, plt_compare);
        size_t unique = 0;
        for (size_t i = 0; i < G.nplts; ) {
            size_t j = i + 1;
            while (j < G.nplts && G.plts[j].stub == G.plts[i].stub)
                j++;
            G.plts[unique++] = G.plts[i];
            i = j;
        }
        G.nplts = unique;
        for (size_t i = 0; i < G.nplts; ++i) {
            uint64_t end = G.plts[i].stub + 16;
            if (i + 1 < G.nplts && G.plts[i + 1].stub > G.plts[i].stub
                && G.plts[i + 1].stub - G.plts[i].stub <= 64)
                end = G.plts[i + 1].stub;
            G.plts[i].end = end;
        }
    }
}

static int got_rel_compare(const void *a, const void *b)
{
    const GotRel *ra = a, *rb = b;
    if (ra->got < rb->got) return -1;
    if (ra->got > rb->got) return 1;
    return 0;
}

static void load_gots(void)
{
    if (G.gots_loaded)
        return;
    G.gots_loaded = 1;
    if (G.image_format == IMAGE_FMT_PE)
        pe_load_gots_unsorted();
    load_sections();
    if (!G.sec_valid || !G.secs)
        return;
    for (size_t si = 0; si < G.shnum; ++si) {
        const RexSec *rs = &G.secs[si];
        if (rs->type != 4 && rs->type != 9)
            continue;
        int rela = rs->type == 4;
        uint64_t esz = rela ? 24 : 16;
        if (rs->entsize != 0 && rs->entsize != esz)
            continue;
        if (rs->off > G.size || rs->size > G.size - rs->off || rs->size % esz)
            continue;
        const RexSec *symsec = NULL;
        const uint8_t *strtab = NULL;
        uint64_t strsz = 0, nsyms = 0;
        if (!symtab_for_reloc(rs, &symsec, &strtab, &strsz, &nsyms))
            continue;
        uint64_t n = rs->size / esz;
        for (uint64_t j = 0; j < n; ++j) {
            const uint8_t *p = G.map + rs->off + j * esz;
            uint64_t roff = rex_rd64(p);
            uint64_t info = rex_rd64(p + 8);
            uint32_t symidx = (uint32_t)(info >> 32);
            RexSym sym;
            if (!symbol_at(G.map + symsec->off, nsyms, symidx, &sym))
                continue;
            const uint8_t *nm = NULL;
            size_t nl = 0;
            str_at(strtab, (size_t)strsz, sym.name_off, &nm, &nl);
            if (nl == 0)
                continue;
            if (G.ngots == G.capgots) {
                size_t nc = G.capgots ? G.capgots * 2 : 64;
                GotRel *next = realloc(G.gots, nc * sizeof *next);
                if (!next) break;
                G.gots = next;
                G.capgots = nc;
            }
            G.gots[G.ngots++] = (GotRel){ roff, nm, nl };
        }
    }
    if (G.ngots > 1)
        qsort(G.gots, G.ngots, sizeof *G.gots, got_rel_compare);
}

static const GotRel *got_lookup(uint64_t got)
{
    load_gots();
    size_t lo = 0, hi = G.ngots;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (G.gots[mid].got < got) lo = mid + 1; else hi = mid;
    }
    if (lo < G.ngots && G.gots[lo].got == got)
        return &G.gots[lo];
    return NULL;
}
