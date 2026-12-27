/* Format-native uniform queries for PE and Mach-O images.

   The ELF analysis engine keeps its existing fast paths; these readers are
   selected only when the opened image is PE or Mach-O.  Every parser uses the
   bounded format helpers from 22_formats.inc/22a_pe_deep.inc and a single
   lazy mapping per query. */

#define FMTQ_MAX_IMPORTS 16384u
#define FMTQ_MAX_EXPORTS 16384u
#define FMTQ_MAX_RELOCS  (1u << 20)

/* --------------------------------------------------------------- PE helpers */

typedef struct {
    const uint8_t *dll;
    size_t dll_len;
    const uint8_t *name;
    size_t name_len;
    uint32_t hint;
    uint32_t ordinal;
    int is_ord;
    uint32_t iat_rva;
    uint64_t iat_va;
    uint32_t int_rva;
    int delay;
    int bound;
} FmtPeImport;

typedef struct {
    FmtPeImport *items;
    size_t count;
    size_t cap;
    uint64_t total;
    int truncated;
} FmtPeImports;

static void fmt_pe_imports_free(FmtPeImports *v)
{
    free(v->items);
    memset(v, 0, sizeof *v);
}

static void fmt_pe_import_push(FmtPeImports *v, const FmtPeImport *rec)
{
    v->total++;
    if (v->count >= v->cap) {
        if (v->cap >= FMTQ_MAX_IMPORTS) {
            v->truncated = 1;
            return;
        }
        size_t nc = v->cap ? v->cap * 2 : 64;
        if (nc > FMTQ_MAX_IMPORTS) nc = FMTQ_MAX_IMPORTS;
        FmtPeImport *next = realloc(v->items, nc * sizeof *next);
        if (!next) {
            v->truncated = 1;
            return;
        }
        v->items = next;
        v->cap = nc;
    }
    v->items[v->count++] = *rec;
}

static void fmt_pe_collect_thunks(const PeMeta *m, uint32_t thunk_rva,
                                  uint32_t iat_rva, const uint8_t *dll,
                                  size_t dll_len, int delay, int bound,
                                  FmtPeImports *out)
{
    uint32_t stride = m->plus ? 8 : 4;
    for (uint32_t ti = 0; ti < 65536; ++ti) {
        if (thunk_rva > UINT32_MAX - ti * stride)
            break;
        uint32_t tr = thunk_rva + ti * stride;
        uint64_t toff = 0, tavail = 0;
        if (!pe_rva_to_offset_local(m->map, m->sz, m->secoff, m->nsecs,
                                    tr, &toff, &tavail) || tavail < stride)
            break;
        uint64_t entry = stride == 4 ? rex_rd32(m->map + toff)
                                     : rex_rd64(m->map + toff);
        if (!entry)
            break;
        int is_ord = stride == 4 ? (entry & 0x80000000u) != 0
                                 : (entry >> 63) != 0;
        FmtPeImport rec;
        memset(&rec, 0, sizeof rec);
        rec.dll = dll;
        rec.dll_len = dll_len;
        rec.delay = delay;
        rec.bound = bound;
        rec.int_rva = tr;
        rec.iat_rva = iat_rva + ti * stride;
        rec.iat_va = m->image_base + (uint64_t)iat_rva + (uint64_t)ti * stride;
        if (is_ord) {
            rec.is_ord = 1;
            rec.ordinal = (uint32_t)(entry & 0xffffu);
        } else {
            uint64_t noff = 0, navail = 0;
            uint32_t nrva = (uint32_t)entry;
            if (pe_rva_to_offset_local(m->map, m->sz, m->secoff, m->nsecs,
                                       nrva, &noff, &navail) && navail >= 3) {
                rec.hint = rex_rd16(m->map + noff);
                const uint8_t *nm = NULL;
                size_t nl = 0;
                str_at(m->map, m->sz, noff + 2, &nm, &nl);
                if (nl > 512) nl = 512;
                rec.name = nm;
                rec.name_len = nl;
            } else {
                rec.name = (const uint8_t *)"";
                rec.name_len = 0;
            }
        }
        fmt_pe_import_push(out, &rec);
        if (out->truncated && out->count >= FMTQ_MAX_IMPORTS)
            break;
    }
}

static void fmt_pe_collect_imports(const PeMeta *m, FmtPeImports *out)
{
    memset(out, 0, sizeof *out);
    if (m->ndirs > 1 && m->dirs[1][0] && m->dirs[1][1]) {
        uint32_t dir_rva = m->dirs[1][0];
        for (uint32_t di = 0; di < 2048; ++di) {
            if (dir_rva > UINT32_MAX - di * 20)
                break;
            uint64_t doff = 0, davail = 0;
            if (!pe_rva_to_offset_local(m->map, m->sz, m->secoff, m->nsecs,
                                        dir_rva + di * 20, &doff, &davail)
                || davail < 20)
                break;
            const uint8_t *d = m->map + doff;
            uint32_t oft = rex_rd32(d), name_rva = rex_rd32(d + 12);
            uint32_t ft = rex_rd32(d + 16);
            if (!oft && !name_rva && !ft)
                break;
            const uint8_t *dll = NULL;
            size_t dll_len = 0;
            pe_meta_cstr(m, name_rva, &dll, &dll_len);
            uint32_t thunk_rva = oft ? oft : ft;
            if (!thunk_rva || !ft)
                continue;
            fmt_pe_collect_thunks(m, thunk_rva, ft, dll, dll_len, 0, 0, out);
            if (out->count >= FMTQ_MAX_IMPORTS && out->truncated)
                return;
        }
    }
    if (m->ndirs > 13 && m->dirs[13][0] && m->dirs[13][1]) {
        uint32_t base_rva = m->dirs[13][0];
        for (uint32_t di = 0; di < 256; ++di) {
            if (base_rva > UINT32_MAX - di * 32)
                break;
            uint64_t doff = 0, davail = 0;
            if (!pe_rva_to_offset_local(m->map, m->sz, m->secoff, m->nsecs,
                                        base_rva + di * 32, &doff, &davail)
                || davail < 32)
                break;
            const uint8_t *d = m->map + doff;
            uint32_t attrs = rex_rd32(d), dll_rva = rex_rd32(d + 4);
            uint32_t iat_rva = rex_rd32(d + 12), int_rva = rex_rd32(d + 16);
            if (!attrs && !dll_rva && !iat_rva && !int_rva)
                break;
            uint32_t thunk_rva = int_rva ? int_rva : iat_rva;
            if (!dll_rva || !thunk_rva || !iat_rva)
                continue;
            const uint8_t *dll = NULL;
            size_t dll_len = 0;
            pe_meta_cstr(m, dll_rva, &dll, &dll_len);
            fmt_pe_collect_thunks(m, thunk_rva, iat_rva, dll, dll_len, 1, 0, out);
            if (out->count >= FMTQ_MAX_IMPORTS && out->truncated)
                return;
        }
    }
}

typedef struct {
    const uint8_t *name;
    size_t name_len;
    int has_name;
    uint32_t ordinal;
    uint32_t rva;
    uint64_t va;
    const uint8_t *forwarded;
    size_t forward_len;
    int is_forwarded;
} FmtPeExport;

typedef struct {
    FmtPeExport *items;
    size_t count;
    size_t cap;
    uint64_t total;
    int truncated;
} FmtPeExports;

static void fmt_pe_exports_free(FmtPeExports *v)
{
    free(v->items);
    memset(v, 0, sizeof *v);
}

static void fmt_pe_export_push(FmtPeExports *v, const FmtPeExport *rec)
{
    v->total++;
    if (v->count >= FMTQ_MAX_EXPORTS) {
        v->truncated = 1;
        return;
    }
    if (v->count == v->cap) {
        size_t nc = v->cap ? v->cap * 2 : 64;
        if (nc > FMTQ_MAX_EXPORTS) nc = FMTQ_MAX_EXPORTS;
        FmtPeExport *next = realloc(v->items, nc * sizeof *next);
        if (!next) {
            v->truncated = 1;
            return;
        }
        v->items = next;
        v->cap = nc;
    }
    v->items[v->count++] = *rec;
}

static void fmt_pe_collect_exports(const PeMeta *m, FmtPeExports *out)
{
    memset(out, 0, sizeof *out);
    uint32_t exp_rva = 0, exp_sz = 0;
    if (m->ndirs > 0 && m->dirs[0][0] && m->dirs[0][1]) {
        exp_rva = m->dirs[0][0];
        exp_sz = m->dirs[0][1];
    }
    if (!exp_rva || !exp_sz)
        return;
    uint64_t eoff = 0, eavail = 0;
    if (!pe_rva_to_offset_local(m->map, m->sz, m->secoff, m->nsecs,
                                exp_rva, &eoff, &eavail) || eavail < 40)
        return;
    const uint8_t *ed = m->map + eoff;
    uint32_t nfuncs = rex_rd32(ed + 20);
    uint32_t nnames = rex_rd32(ed + 24);
    uint32_t funcs_rva = rex_rd32(ed + 28);
    uint32_t names_rva = rex_rd32(ed + 32);
    uint32_t ords_rva = rex_rd32(ed + 36);
    uint32_t base = rex_rd32(ed + 16);
    if (nfuncs > 65535) nfuncs = 65535;
    if (nnames > 65535) nnames = 65535;
    uint8_t *ord_named = nfuncs ? calloc((nfuncs + 7) / 8, 1) : NULL;
    for (uint32_t i = 0; i < nnames; ++i) {
        if (names_rva > UINT32_MAX - i * 4)
            break;
        uint64_t noff = 0, navail = 0;
        if (!pe_rva_to_offset_local(m->map, m->sz, m->secoff, m->nsecs,
                                    names_rva + i * 4, &noff, &navail)
            || navail < 4)
            break;
        const uint8_t *nm = NULL;
        size_t nl = 0;
        pe_meta_cstr(m, rex_rd32(m->map + noff), &nm, &nl);
        if (ords_rva > UINT32_MAX - i * 2)
            continue;
        uint64_t ooff = 0, oavail = 0;
        if (!pe_rva_to_offset_local(m->map, m->sz, m->secoff, m->nsecs,
                                    ords_rva + i * 2, &ooff, &oavail)
            || oavail < 2)
            continue;
        uint16_t ord = rex_rd16(m->map + ooff);
        if (ord >= nfuncs)
            continue;
        if (ord_named) ord_named[ord >> 3] |= (uint8_t)(1u << (ord & 7));
        if (funcs_rva > UINT32_MAX - (uint32_t)ord * 4)
            continue;
        uint64_t foff = 0, favail = 0;
        if (!pe_rva_to_offset_local(m->map, m->sz, m->secoff, m->nsecs,
                                    funcs_rva + (uint32_t)ord * 4,
                                    &foff, &favail) || favail < 4)
            continue;
        uint32_t frva = rex_rd32(m->map + foff);
        FmtPeExport rec;
        memset(&rec, 0, sizeof rec);
        rec.name = nm;
        rec.name_len = nl;
        rec.has_name = 1;
        rec.ordinal = (uint32_t)((uint64_t)ord + base);
        rec.rva = frva;
        rec.va = m->image_base + frva;
        if (frva >= exp_rva && frva - exp_rva < exp_sz) {
            rec.is_forwarded = 1;
            pe_meta_cstr(m, frva, &rec.forwarded, &rec.forward_len);
        }
        fmt_pe_export_push(out, &rec);
    }
    for (uint32_t ord = 0; ord < nfuncs; ++ord) {
        if (ord_named && (ord_named[ord >> 3] & (1u << (ord & 7))))
            continue;
        if (funcs_rva > UINT32_MAX - ord * 4)
            continue;
        uint64_t foff = 0, favail = 0;
        if (!pe_rva_to_offset_local(m->map, m->sz, m->secoff, m->nsecs,
                                    funcs_rva + ord * 4, &foff, &favail)
            || favail < 4)
            continue;
        uint32_t frva = rex_rd32(m->map + foff);
        if (!frva)
            continue;
        FmtPeExport rec;
        memset(&rec, 0, sizeof rec);
        rec.ordinal = (uint32_t)((uint64_t)ord + base);
        rec.rva = frva;
        rec.va = m->image_base + frva;
        if (frva >= exp_rva && frva - exp_rva < exp_sz) {
            rec.is_forwarded = 1;
            pe_meta_cstr(m, frva, &rec.forwarded, &rec.forward_len);
        }
        fmt_pe_export_push(out, &rec);
    }
    free(ord_named);
}

static const char *fmt_pe_reloc_type_name(uint32_t t)
{
    switch (t) {
    case 0: return "ABSOLUTE";
    case 1: return "HIGH";
    case 2: return "LOW";
    case 3: return "HIGHLOW";
    case 4: return "HIGHADJ";
    case 5: return "MIPS_JMPADDR";
    case 6: return "SECTION";
    case 7: return "REL32";
    case 8: return "RISCV_LOW12S";
    case 9: return "RISCV_HIGH20";
    case 10: return "DIR64";
    default: return "UNKNOWN";
    }
}

static int fmt_pe_reloc_scan(const PeMeta *m, uint64_t cursor, uint64_t limit,
                             Buf *out, uint64_t *emitted, uint64_t *next_out,
                             int *has_next, uint64_t *total_out, int *trunc_out)
{
    uint64_t total = 0, emitted_n = 0, next = 0;
    int has_more = 0, trunc = 0;
    if (m->ndirs <= 5 || !m->dirs[5][0] || !m->dirs[5][1])
        return 0;
    uint32_t dir_rva = m->dirs[5][0];
    uint32_t dir_sz = m->dirs[5][1];
    uint64_t base_off = 0, base_avail = 0;
    if (!pe_rva_to_offset_local(m->map, m->sz, m->secoff, m->nsecs,
                                dir_rva, &base_off, &base_avail))
        return 0;
    uint64_t span = base_avail < dir_sz ? base_avail : (uint64_t)dir_sz;
    uint64_t at = 0;
    uint32_t bi = 0;
    while (at + 8 <= span && bi < 65536) {
        const uint8_t *bp = m->map + base_off + at;
        uint32_t page_rva = rex_rd32(bp);
        uint32_t bsz = rex_rd32(bp + 4);
        if (bsz < 8 || bsz > span - at)
            break;
        uint32_t nent = (bsz - 8) / 2;
        for (uint32_t ei = 0; ei < nent; ++ei) {
            if (total >= FMTQ_MAX_RELOCS) { trunc = 1; break; }
            uint16_t raw = rex_rd16(bp + 8 + ei * 2);
            uint16_t type = raw >> 12;
            uint16_t off = raw & 0x0fff;
            if (out && total >= cursor) {
                if (emitted_n < limit) {
                    if (emitted_n) buf_ch(out, ',');
                    buf_ch(out, '{');
                    int f = 1;
                    buf_dec_field(out, "index", total, &f);
                    buf_hex_field(out, "page_rva", page_rva, &f);
                    buf_hex_field(out, "block", bi, &f);
                    buf_hex_field(out, "block_size", bsz, &f);
                    buf_dec_field(out, "type", type, &f);
                    buf_key(out, "type_name", &f);
                    const char *tn = fmt_pe_reloc_type_name(type);
                    buf_json_cstr(out, tn, strlen(tn));
                    buf_hex_field(out, "offset", off, &f);
                    uint64_t rva = (uint64_t)page_rva + off;
                    buf_hex_field(out, "rva", rva, &f);
                    buf_hex_field(out, "va", m->image_base + rva, &f);
                    buf_ch(out, '}');
                    emitted_n++;
                } else {
                    has_more = 1;
                }
            }
            total++;
        }
        if (trunc) break;
        uint64_t adv = ((uint64_t)bsz + 3) & ~3ull;
        if (adv > span - at) adv = bsz;
        at += adv;
        bi++;
    }
    if (out && has_more && emitted_n < limit)
        has_more = 0;
    if (out && cursor + emitted_n < total) {
        has_more = 1;
        next = cursor + emitted_n;
    }
    if (total_out) *total_out = total;
    if (trunc_out) *trunc_out = trunc;
    if (emitted) *emitted = emitted_n;
    if (next_out) *next_out = next;
    if (has_next) *has_next = has_more && out != NULL;
    return 1;
}

typedef struct {
    uint32_t entries;
    int has_debug_dir;
    uint32_t debug_dir_rva;
    uint32_t debug_dir_size;
    int has_pdb;
    const uint8_t *pdb;
    size_t pdb_len;
    uint32_t pdb_age;
    char guid[40];
    int has_guid;
    uint32_t pdb_rva;
    uint32_t pdb_ptr;
    uint32_t pdb_size;
    int embedded_pdb;
} FmtPeDebug;

static void fmt_pe_parse_debug(const PeMeta *m, FmtPeDebug *d)
{
    memset(d, 0, sizeof *d);
    if (m->ndirs <= 6 || !m->dirs[6][0] || !m->dirs[6][1])
        return;
    d->has_debug_dir = 1;
    d->debug_dir_rva = m->dirs[6][0];
    d->debug_dir_size = m->dirs[6][1];
    uint64_t doff = 0, davail = 0;
    if (!pe_rva_to_offset_local(m->map, m->sz, m->secoff, m->nsecs,
                                m->dirs[6][0], &doff, &davail))
        return;
    uint64_t dbg_bytes = m->dirs[6][1] < davail ? m->dirs[6][1] : davail;
    uint32_t entries = (uint32_t)(dbg_bytes / 28);
    if (entries > 64) entries = 64;
    d->entries = entries;
    for (uint32_t i = 0; i < entries; ++i) {
        const uint8_t *de = m->map + doff + i * 28;
        uint32_t dtype = rex_rd32(de + 12);
        uint32_t dsize = rex_rd32(de + 16);
        uint32_t draw = rex_rd32(de + 20);
        uint32_t dptr = rex_rd32(de + 24);
        uint64_t off = 0, avail = 0;
        if (draw) {
            if (!pe_rva_to_offset_local(m->map, m->sz, m->secoff, m->nsecs,
                                        draw, &off, &avail))
                continue;
        } else if (dptr <= m->sz) {
            off = dptr;
            avail = m->sz - dptr;
        } else {
            continue;
        }
        if (dsize > avail) dsize = (uint32_t)avail;
        if (dtype == 2 && dsize >= 24 && !d->has_pdb) {
            const uint8_t *cv = m->map + off;
            if (memcmp(cv, "RSDS", 4) == 0) {
                static const char hx[] = "0123456789abcdef";
                int gp = 0;
                for (int b = 0; b < 16; ++b) {
                    d->guid[gp++] = hx[cv[4 + b] >> 4];
                    d->guid[gp++] = hx[cv[4 + b] & 15];
                }
                d->guid[gp] = 0;
                d->has_guid = 1;
                d->pdb_age = rex_rd32(cv + 20);
                size_t lim = dsize < (1u << 20) ? dsize : (1u << 20);
                size_t offs = 24;
                while (offs < lim && cv[offs]) offs++;
                if (offs > 24 && offs < lim) {
                    d->pdb = cv + 24;
                    d->pdb_len = offs - 24;
                    d->has_pdb = 1;
                    d->pdb_rva = draw;
                    d->pdb_ptr = dptr;
                    d->pdb_size = dsize;
                }
            } else if (memcmp(cv, "NB10", 4) == 0 && dsize > 16) {
                d->pdb_age = rex_rd32(cv + 12);
                size_t lim = dsize < (1u << 20) ? dsize : (1u << 20);
                size_t offs = 16;
                while (offs < lim && cv[offs]) offs++;
                if (offs > 16 && offs < lim) {
                    d->pdb = cv + 16;
                    d->pdb_len = offs - 16;
                    d->has_pdb = 1;
                    d->pdb_rva = draw;
                    d->pdb_ptr = dptr;
                    d->pdb_size = dsize;
                }
            }
        } else if ((dtype == 17 || dtype == 20) && dsize >= 4) {
            const uint8_t *cv = m->map + off;
            if (memcmp(cv, "MPDB", 4) == 0 || memcmp(cv, "BSJB", 4) == 0)
                d->embedded_pdb = 1;
        }
    }
}

static void fmt_pe_emit_pdb_obj(Buf *out, const PeMeta *m, const FmtPeDebug *d,
                                int *f)
{
    buf_key(out, "pdb", f);
    buf_ch(out, '{');
    int pf = 1;
    buf_bool_field(out, "present", d->has_pdb || d->embedded_pdb, &pf);
    buf_bool_field(out, "embedded", d->embedded_pdb, &pf);
    if (d->has_pdb) {
        buf_str_field(out, "path", d->pdb, d->pdb_len, &pf);
        buf_dec_field(out, "age", d->pdb_age, &pf);
        if (d->has_guid)
            buf_str_field(out, "guid", (const uint8_t *)d->guid,
                          strlen(d->guid), &pf);
        buf_hex_field(out, "debug_dir_rva", d->debug_dir_rva, &pf);
        buf_hex_field(out, "debug_dir_size", d->debug_dir_size, &pf);
        buf_hex_field(out, "rva", d->pdb_rva, &pf);
        buf_hex_field(out, "raw_offset", d->pdb_ptr, &pf);
        buf_hex_field(out, "size", d->pdb_size, &pf);
        if (m->image_base <= UINT64_MAX - d->pdb_rva)
            buf_hex_field(out, "va", m->image_base + d->pdb_rva, &pf);
    }
    buf_ch(out, '}');
}

static int fmt_pe_find_adjacent_pdb(const uint8_t *path, size_t path_len,
                                    const FmtPeDebug *d, char *out, size_t cap)
{
    if (!path || path_len == 0 || path_len >= 4096 || !cap)
        return 0;
    size_t slash = 0;
    for (size_t i = 0; i < path_len; ++i)
        if (path[i] == '/') slash = i + 1;
    char dir[4096];
    if (slash >= sizeof dir) return 0;
    memcpy(dir, path, slash);
    dir[slash] = 0;
    char cand1[4096], cand2[4096];
    const char *cands[2] = { NULL, NULL };
    int nc = 0;
    if (d && d->has_pdb && d->pdb_len && d->pdb_len < 1024) {
        const uint8_t *base = d->pdb;
        size_t blen = d->pdb_len;
        for (size_t i = 0; i < blen; ++i)
            if (d->pdb[i] == '/' || d->pdb[i] == '\\') {
                base = d->pdb + i + 1;
                blen -= i + 1;
                break;
            }
        if (blen && blen < 256) {
            int n = snprintf(cand1, sizeof cand1, "%.*s%.*s", (int)slash, dir,
                             (int)blen, (const char *)base);
            if (n > 0 && (size_t)n < sizeof cand1)
                cands[nc++] = cand1;
        }
    }
    {
        const uint8_t *base = path + slash;
        size_t blen = path_len - slash;
        size_t dot = blen;
        for (size_t i = blen; i > 0; --i)
            if (base[i - 1] == '.') { dot = i - 1; break; }
        if (dot && dot < 256) {
            int n = snprintf(cand2, sizeof cand2, "%.*s%.*s.pdb",
                             (int)slash, dir, (int)dot, (const char *)base);
            if (n > 0 && (size_t)n < sizeof cand2) {
                if (nc == 0 || strcmp(cand2, cand1) != 0)
                    cands[nc++] = cand2;
            }
        }
    }
    for (int i = 0; i < nc; ++i) {
        size_t l = strlen(cands[i]);
        if (l < cap && pdb_path_is_pdb((const uint8_t *)cands[i], l)) {
            memcpy(out, cands[i], l + 1);
            return 1;
        }
    }
    return 0;
}

static const char *fmt_pe_arch_name(uint16_t machine)
{
    switch (machine) {
    case 0x014c: return "x86";
    case 0x8664: return "x86-64";
    case 0x01c0: return "arm";
    case 0x01c4: return "arm";
    case 0xaa64: return "aarch64";
    case 0x0200: return "ia64";
    case 0x5032: return "riscv32";
    case 0x5064: return "riscv64";
    default: return "unknown";
    }
}

static void fmt_pe_emit_bound_imports(Buf *out, const PeMeta *m, int *f)
{
    buf_key(out, "bound_imports", f);
    buf_ch(out, '{');
    int bf = 1;
    int present = m->ndirs > 11 && m->dirs[11][0] && m->dirs[11][1];
    buf_bool_field(out, "present", present, &bf);
    if (!present) {
        buf_ch(out, '}');
        return;
    }
    uint32_t rva = m->dirs[11][0], sz = m->dirs[11][1];
    buf_hex_field(out, "rva", rva, &bf);
    buf_hex_field(out, "size", sz, &bf);
    uint64_t off = 0, avail = 0;
    int ok = pe_rva_to_offset_local(m->map, m->sz, m->secoff, m->nsecs,
                                    rva, &off, &avail);
    buf_key(out, "items", &bf);
    buf_ch(out, '[');
    uint64_t n = 0;
    if (ok && avail >= 8) {
        uint64_t lim = avail < sz ? avail : (uint64_t)sz;
        uint64_t at = 0;
        while (at + 8 <= lim && n < 64) {
            const uint8_t *p = m->map + off + at;
            uint32_t ts = rex_rd32(p);
            uint16_t name_off = rex_rd16(p + 4);
            uint16_t nfw = rex_rd16(p + 6);
            if (!ts && !name_off && !nfw)
                break;
            const uint8_t *nm = (const uint8_t *)"";
            size_t nl = 0;
            if (name_off && at + name_off < lim) {
                const uint8_t *q = m->map + off + at + name_off;
                size_t ml = (size_t)(lim - (at + name_off));
                size_t k = 0;
                while (k < ml && q[k] && k < 512) k++;
                if (k && k < ml) { nm = q; nl = k; }
            }
            if (!nl)
                pe_meta_cstr(m, name_off, &nm, &nl);
            if (n) buf_ch(out, ',');
            buf_ch(out, '{');
            int ef = 1;
            buf_str_field(out, "name", nm, nl, &ef);
            buf_hex_field(out, "timestamp", ts, &ef);
            buf_dec_field(out, "forwarder_refs", nfw, &ef);
            buf_ch(out, '}');
            n++;
            uint64_t step = 8 + (uint64_t)nfw * 8;
            if (step > lim - at) break;
            at += step;
        }
    }
    buf_ch(out, ']');
    buf_dec_field(out, "count", n, &bf);
    buf_ch(out, '}');
}

static void fmt_pe_emit_tls_callbacks(Buf *out, const PeMeta *m, const uint8_t *map,
                                      size_t sz, int *f)
{
    buf_key(out, "tls_callbacks", f);
    buf_ch(out, '[');
    int tfirst = 1;
    if (m->ndirs > 9 && m->dirs[9][0] && m->dirs[9][1]) {
        uint64_t toff = 0, tavail = 0;
        int tls_ok = pe_rva_to_offset_local(map, sz, m->secoff, m->nsecs,
                                            m->dirs[9][0], &toff, &tavail);
        size_t cb_off = m->plus ? 24 : 12;
        if (tls_ok && tavail >= cb_off + (m->plus ? 8 : 4)) {
            uint64_t cb_va = m->plus ? rex_rd64(map + toff + cb_off)
                                     : rex_rd32(map + toff + cb_off);
            if (cb_va >= m->image_base) {
                uint32_t cb_rva = (uint32_t)(cb_va - m->image_base);
                for (int i = 0; i < 32; ++i) {
                    uint64_t coff = 0, cavail = 0;
                    if (!pe_rva_to_offset_local(map, sz, m->secoff, m->nsecs,
                                                cb_rva + (uint32_t)i * (m->plus ? 8 : 4),
                                                &coff, &cavail)
                        || cavail < (m->plus ? 8u : 4u))
                        break;
                    uint64_t fn = m->plus ? rex_rd64(map + coff)
                                         : rex_rd32(map + coff);
                    if (!fn) break;
                    if (!tfirst) buf_ch(out, ',');
                    tfirst = 0;
                    buf_hex_str(out, fn);
                }
            }
        }
    }
    buf_ch(out, ']');
}

static int emit_fmt_pe_summary(Buf *out, const uint8_t *path, size_t path_len)
{
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    PeMeta m;
    if (!pe_parse_meta(map, sz, &m)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    FmtPeImports imps;
    FmtPeExports exps;
    fmt_pe_collect_imports(&m, &imps);
    fmt_pe_collect_exports(&m, &exps);
    uint64_t reloc_total = 0;
    int reloc_trunc = 0;
    int have_relocs = fmt_pe_reloc_scan(&m, 0, 0, NULL, NULL, NULL, NULL,
                                        &reloc_total, &reloc_trunc);
    FmtPeDebug dbg;
    fmt_pe_parse_debug(&m, &dbg);
    uint64_t delay_count = 0;
    for (size_t i = 0; i < imps.count; ++i)
        if (imps.items[i].delay) delay_count++;

    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    pe_emit_summary_fields(out, &m, &f);
    buf_key(out, "arch", &f);
    const char *an = fmt_pe_arch_name(m.machine);
    buf_json_cstr(out, an, strlen(an));
    buf_hex_field(out, "entry", m.image_base + m.entry_rva, &f);
    buf_hex_field(out, "file_size", sz, &f);
    buf_key(out, "type", &f);
    buf_json_cstr(out, (m.chars & 0x2000) ? "dll" : "executable",
                  (m.chars & 0x2000) ? 3 : 10);
    buf_dec_field(out, "section_count", m.nsecs, &f);
    buf_dec_field(out, "import_count", imps.total, &f);
    buf_dec_field(out, "delay_import_count", delay_count, &f);
    buf_bool_field(out, "imports_truncated", imps.truncated, &f);
    buf_dec_field(out, "export_count", exps.total, &f);
    buf_bool_field(out, "exports_truncated", exps.truncated, &f);
    buf_dec_field(out, "relocation_count", have_relocs ? reloc_total : 0, &f);
    if (reloc_trunc) buf_bool_field(out, "relocations_truncated", 1, &f);
    buf_bool_field(out, "debug_info", dbg.entries > 0 || dbg.has_pdb, &f);
    buf_bool_field(out, "has_debug_directory", dbg.has_debug_dir, &f);
    buf_bool_field(out, "has_pdb", dbg.has_pdb, &f);
    if (dbg.has_pdb) {
        buf_str_field(out, "pdb", dbg.pdb, dbg.pdb_len, &f);
        buf_dec_field(out, "pdb_age", dbg.pdb_age, &f);
        if (dbg.has_guid)
            buf_str_field(out, "pdb_guid", (const uint8_t *)dbg.guid,
                          strlen(dbg.guid), &f);
    }
    buf_bool_field(out, "resources_present",
                   m.ndirs > 2 && m.dirs[2][0] && m.dirs[2][1], &f);
    if (m.ndirs > 2 && m.dirs[2][0] && m.dirs[2][1]) {
        buf_hex_field(out, "resources_rva", m.dirs[2][0], &f);
        buf_hex_field(out, "resources_size", m.dirs[2][1], &f);
    }
    buf_bool_field(out, "tls_present", m.ndirs > 9 && m.dirs[9][0] && m.dirs[9][1], &f);
    buf_bool_field(out, "unwind_present",
                   m.plus && m.ndirs > 3 && m.dirs[3][0] && m.dirs[3][1], &f);
    if (m.plus && m.ndirs > 3 && m.dirs[3][0] && m.dirs[3][1]) {
        buf_hex_field(out, "unwind_rva", m.dirs[3][0], &f);
        buf_hex_field(out, "unwind_size", m.dirs[3][1], &f);
        buf_dec_field(out, "unwind_entries", (uint64_t)m.dirs[3][1] / 12, &f);
    }
    buf_bool_field(out, "load_config_present",
                   m.ndirs > 10 && m.dirs[10][0] && m.dirs[10][1], &f);
    buf_bool_field(out, "security_present",
                   m.ndirs > 4 && m.dirs[4][0] && m.dirs[4][1], &f);
    pe_emit_rich_header(out, &m, &f);
    pe_emit_tls_directory(out, &m, &f);
    fmt_pe_emit_tls_callbacks(out, &m, map, sz, &f);
    pe_emit_load_config(out, &m, &f);
    pe_emit_security(out, &m, &f);
    pe_emit_resources(out, &m, 64, &f);
    pe_emit_exception_items(out, &m, 64, &f);
    pe_emit_debug_items(out, &m, &f);
    fmt_pe_emit_bound_imports(out, &m, &f);
    buf_key(out, "hardening", &f);
    buf_ch(out, '{');
    int hf = 1;
    buf_bool_field(out, "aslr", (m.dll_chars & 0x0040) != 0, &hf);
    buf_bool_field(out, "dep", (m.dll_chars & 0x0100) != 0, &hf);
    buf_bool_field(out, "cfg_guard", (m.dll_chars & 0x4000) != 0, &hf);
    buf_bool_field(out, "high_entropy_va", (m.dll_chars & 0x0020) != 0, &hf);
    buf_bool_field(out, "force_integrity", (m.dll_chars & 0x0080) != 0, &hf);
    buf_bool_field(out, "no_seh", (m.dll_chars & 0x0400) != 0, &hf);
    buf_bool_field(out, "authenticode", m.ndirs > 4 && m.dirs[4][0] && m.dirs[4][1], &hf);
    buf_bool_field(out, "bound_imports", m.ndirs > 11 && m.dirs[11][0] && m.dirs[11][1], &hf);
    buf_ch(out, '}');
    buf_key(out, "provenance", &f);
    buf_json_cstr(out, "pe_headers_and_directories", strlen("pe_headers_and_directories"));
    buf_key(out, "confidence", &f);
    buf_json_cstr(out, "high", strlen("high"));
    buf_ch(out, '}');
    fmt_pe_imports_free(&imps);
    fmt_pe_exports_free(&exps);
    fmt_close_map(map, sz);
    return AN_OK;
}

static int emit_fmt_pe_segments(Buf *out, const uint8_t *path, size_t path_len)
{
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    PeMeta m;
    if (!pe_parse_meta(map, sz, &m)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    uint32_t sec_align = 0x1000;
    {
        uint32_t peoff = rex_rd32(map + 60);
        uint64_t optoff = (uint64_t)peoff + 24;
        if (optoff + 36 <= sz) {
            uint32_t v = rex_rd32(map + optoff + 32);
            if (v) sec_align = v;
        }
    }
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, m.plus ? "PE32+" : "PE32", m.plus ? 5 : 4);
    buf_bool_field(out, "valid", 1, &f);
    buf_key(out, "items", &f);
    buf_ch(out, '[');
    for (uint16_t i = 0; i < m.nsecs && i < 512; ++i) {
        const uint8_t *sh = map + m.secoff + (uint64_t)i * 40;
        uint32_t vsize = rex_rd32(sh + 8);
        uint32_t rva = rex_rd32(sh + 12);
        uint32_t rawsz = rex_rd32(sh + 16);
        uint32_t rawoff = rex_rd32(sh + 20);
        uint32_t schars = rex_rd32(sh + 36);
        size_t nl = 0;
        while (nl < 8 && sh[nl]) nl++;
        int rd = (schars & 0x40000000) != 0;
        int wr = (schars & 0x80000000) != 0;
        int ex = (schars & 0x20000000) != 0;
        char perms[4] = { rd ? 'r' : '-', wr ? 'w' : '-', ex ? 'x' : '-', 0 };
        int eflags = (wr ? 1 : 0) | (rd ? 2 : 0) | (ex ? 4 : 0);
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int sf = 1;
        buf_dec_field(out, "index", i, &sf);
        buf_str_field(out, "name", sh, nl, &sf);
        buf_dec_field(out, "type", rawsz ? 1 : 8, &sf);
        buf_key(out, "type_name", &sf);
        buf_json_cstr(out, rawsz ? "section" : "bss", rawsz ? 7 : 3);
        buf_hex_field(out, "flags", (uint64_t)eflags, &sf);
        buf_bool_field(out, "read", rd, &sf);
        buf_bool_field(out, "write", wr, &sf);
        buf_bool_field(out, "exec", ex, &sf);
        buf_key(out, "perms", &sf);
        buf_json_cstr(out, perms, strlen(perms));
        buf_hex_field(out, "offset", rawoff, &sf);
        buf_hex_field(out, "va", m.image_base + rva, &sf);
        buf_hex_field(out, "virtual_address", rva, &sf);
        buf_hex_field(out, "vsize", vsize, &sf);
        buf_hex_field(out, "filesz", rawsz, &sf);
        buf_hex_field(out, "virtual_size", vsize, &sf);
        buf_hex_field(out, "raw_size", rawsz, &sf);
        buf_hex_field(out, "raw_offset", rawoff, &sf);
        buf_hex_field(out, "characteristics", schars, &sf);
        buf_hex_field(out, "align", sec_align, &sf);
        buf_hex_field(out, "alignment", sec_align, &sf);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_ch(out, '}');
    fmt_close_map(map, sz);
    return AN_OK;
}

static int emit_fmt_pe_relocs(Buf *out, const uint8_t *path, size_t path_len,
                              uint64_t cursor, uint64_t limit)
{
    if (limit == 0) limit = 256;
    if (limit > AN_MAX_PAGE) limit = AN_MAX_PAGE;
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    PeMeta m;
    if (!pe_parse_meta(map, sz, &m)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, m.plus ? "PE32+" : "PE32", m.plus ? 5 : 4);
    buf_key(out, "items", &f);
    buf_ch(out, '[');
    uint64_t emitted = 0, next = 0, total = 0;
    int has_next = 0, trunc = 0;
    int have = fmt_pe_reloc_scan(&m, cursor, limit, out, &emitted, &next,
                                 &has_next, &total, &trunc);
    if (!have) total = 0;
    if (cursor > total) {
        fmt_close_map(map, sz);
        return AN_ERR_CURSOR;
    }
    buf_ch(out, ']');
    buf_dec_field(out, "count", total, &f);
    buf_bool_field(out, "truncated", trunc, &f);
    buf_key(out, "stop_reason", &f);
    buf_json_cstr(out, has_next ? "page_limit" : "end", has_next ? 10 : 3);
    if (has_next) {
        buf_key(out, "next_cursor", &f);
        buf_hex_str(out, next);
    }
    buf_ch(out, '}');
    fmt_close_map(map, sz);
    return AN_OK;
}

static void fmt_pe_emit_import_row(Buf *out, const FmtPeImport *r, int *first)
{
    if (!*first) buf_ch(out, ',');
    *first = 0;
    buf_ch(out, '{');
    int f = 1;
    buf_str_field(out, "dll", r->dll ? r->dll : (const uint8_t *)"",
                  r->dll_len, &f);
    if (r->is_ord) {
        buf_dec_field(out, "ordinal", r->ordinal, &f);
    } else {
        buf_dec_field(out, "hint", r->hint, &f);
        buf_str_field(out, "name", r->name ? r->name : (const uint8_t *)"",
                      r->name_len, &f);
    }
    buf_hex_field(out, "int_rva", r->int_rva, &f);
    buf_hex_field(out, "iat_rva", r->iat_rva, &f);
    buf_hex_field(out, "iat_va", r->iat_va, &f);
    buf_hex_field(out, "slot", r->iat_va, &f);
    buf_hex_field(out, "slot_address", r->iat_va, &f);
    if (r->delay) buf_bool_field(out, "delay", 1, &f);
    if (r->bound) buf_bool_field(out, "bound", 1, &f);
    buf_ch(out, '}');
}

static void fmt_pe_emit_export_row(Buf *out, const FmtPeExport *r, int *first)
{
    if (!*first) buf_ch(out, ',');
    *first = 0;
    buf_ch(out, '{');
    int f = 1;
    if (r->has_name)
        buf_str_field(out, "name", r->name, r->name_len, &f);
    buf_dec_field(out, "ordinal", r->ordinal, &f);
    buf_hex_field(out, "rva", r->rva, &f);
    if (r->is_forwarded) {
        buf_str_field(out, "forwarded", r->forwarded, r->forward_len, &f);
    } else {
        buf_hex_field(out, "va", r->va, &f);
    }
    buf_ch(out, '}');
}

static int emit_fmt_pe_dynamic(Buf *out, const uint8_t *path, size_t path_len)
{
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    PeMeta m;
    if (!pe_parse_meta(map, sz, &m)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    FmtPeImports imps;
    FmtPeExports exps;
    fmt_pe_collect_imports(&m, &imps);
    fmt_pe_collect_exports(&m, &exps);
    FmtPeDebug dbg;
    fmt_pe_parse_debug(&m, &dbg);
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, m.plus ? "PE32+" : "PE32", m.plus ? 5 : 4);
    buf_bool_field(out, "present", 1, &f);
    buf_key(out, "subsystem", &f);
    const char *sn = pe_subsystem_name(m.subsystem);
    buf_json_cstr(out, sn, strlen(sn));
    buf_dec_field(out, "subsystem_id", m.subsystem, &f);
    buf_bool_field(out, "dynamically_linked", 1, &f);
    buf_dec_field(out, "imports_total", imps.total, &f);
    buf_bool_field(out, "imports_truncated", imps.truncated || imps.count > 512, &f);
    buf_key(out, "import_items", &f);
    buf_ch(out, '[');
    int ifirst = 1;
    size_t icount = imps.count < 512 ? imps.count : 512;
    for (size_t i = 0; i < icount; ++i)
        fmt_pe_emit_import_row(out, &imps.items[i], &ifirst);
    buf_ch(out, ']');
    buf_key(out, "delay_import_items", &f);
    buf_ch(out, '[');
    int dfirst = 1;
    uint64_t delay_total = 0, delay_emit = 0;
    for (size_t i = 0; i < imps.count; ++i) {
        if (!imps.items[i].delay) continue;
        delay_total++;
        if (delay_emit >= 512) continue;
        fmt_pe_emit_import_row(out, &imps.items[i], &dfirst);
        delay_emit++;
    }
    buf_ch(out, ']');
    buf_dec_field(out, "delay_imports_total", delay_total, &f);
    buf_dec_field(out, "exports_total", exps.total, &f);
    buf_bool_field(out, "exports_truncated", exps.truncated || exps.count > 512, &f);
    buf_key(out, "export_items", &f);
    buf_ch(out, '[');
    int efirst = 1;
    size_t ecount = exps.count < 512 ? exps.count : 512;
    for (size_t i = 0; i < ecount; ++i)
        fmt_pe_emit_export_row(out, &exps.items[i], &efirst);
    buf_ch(out, ']');
    fmt_pe_emit_tls_callbacks(out, &m, map, sz, &f);
    fmt_pe_emit_bound_imports(out, &m, &f);
    fmt_pe_emit_pdb_obj(out, &m, &dbg, &f);
    buf_key(out, "provenance", &f);
    buf_json_cstr(out, "pe_import_export_directories", strlen("pe_import_export_directories"));
    buf_ch(out, '}');
    fmt_pe_imports_free(&imps);
    fmt_pe_exports_free(&exps);
    fmt_close_map(map, sz);
    return AN_OK;
}

static int emit_fmt_pe_notes(Buf *out, const uint8_t *path, size_t path_len)
{
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    PeMeta m;
    if (!pe_parse_meta(map, sz, &m)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    FmtPeDebug dbg;
    fmt_pe_parse_debug(&m, &dbg);
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, m.plus ? "PE32+" : "PE32", m.plus ? 5 : 4);
    buf_key(out, "notes", &f);
    buf_ch(out, '[');
    uint64_t count = 0;
    int nf = 1;
    if (!nf) buf_ch(out, ',');
    nf = 0; count++;
    buf_ch(out, '{');
    int ef = 1;
    buf_key(out, "kind", &ef);
    buf_json_cstr(out, "checksum", strlen("checksum"));
    buf_hex_field(out, "value", m.checksum, &ef);
    buf_ch(out, '}');
    if (!nf) buf_ch(out, ',');
    nf = 0; count++;
    buf_ch(out, '{');
    ef = 1;
    buf_key(out, "kind", &ef);
    buf_json_cstr(out, "debug_directory", strlen("debug_directory"));
    buf_bool_field(out, "present", dbg.has_debug_dir, &ef);
    if (dbg.has_debug_dir) {
        buf_hex_field(out, "rva", dbg.debug_dir_rva, &ef);
        buf_hex_field(out, "size", dbg.debug_dir_size, &ef);
        buf_dec_field(out, "entries", dbg.entries, &ef);
    }
    buf_ch(out, '}');
    if (!nf) buf_ch(out, ',');
    nf = 0; count++;
    buf_ch(out, '{');
    ef = 1;
    buf_key(out, "kind", &ef);
    buf_json_cstr(out, "pdb", strlen("pdb"));
    buf_bool_field(out, "present", dbg.has_pdb || dbg.embedded_pdb, &ef);
    if (dbg.has_pdb) {
        buf_str_field(out, "path", dbg.pdb, dbg.pdb_len, &ef);
        buf_dec_field(out, "age", dbg.pdb_age, &ef);
        if (dbg.has_guid)
            buf_str_field(out, "guid", (const uint8_t *)dbg.guid,
                          strlen(dbg.guid), &ef);
        buf_hex_field(out, "rva", dbg.pdb_rva, &ef);
    }
    buf_ch(out, '}');
    if (!nf) buf_ch(out, ',');
    nf = 0; count++;
    buf_ch(out, '{');
    ef = 1;
    buf_key(out, "kind", &ef);
    buf_json_cstr(out, "security", strlen("security"));
    buf_bool_field(out, "present",
                   m.ndirs > 4 && m.dirs[4][0] && m.dirs[4][1], &ef);
    buf_ch(out, '}');
    buf_ch(out, ']');
    buf_dec_field(out, "count", count, &f);
    buf_hex_field(out, "checksum", m.checksum, &f);
    buf_bool_field(out, "checksum_present", m.checksum != 0, &f);
    pe_emit_rich_header(out, &m, &f);
    pe_emit_resources(out, &m, 64, &f);
    pe_emit_debug_items(out, &m, &f);
    pe_emit_security(out, &m, &f);
    fmt_pe_emit_pdb_obj(out, &m, &dbg, &f);
    buf_key(out, "provenance", &f);
    buf_json_cstr(out, "pe_debug_resources_security", strlen("pe_debug_resources_security"));
    buf_ch(out, '}');
    fmt_close_map(map, sz);
    return AN_OK;
}

static int emit_fmt_pe_line(Buf *out, const uint8_t *path, size_t path_len,
                            uint64_t va)
{
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    PeMeta m;
    if (!pe_parse_meta(map, sz, &m)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    FmtPeDebug dbg;
    fmt_pe_parse_debug(&m, &dbg);
    uint64_t rva = va >= m.image_base ? va - m.image_base : va;
    char cand[4096];
    int have_adj = fmt_pe_find_adjacent_pdb(path, path_len, &dbg,
                                            cand, sizeof cand);
    Buf tmp = {0};
    int prc = AN_ERR_QUERY;
    int found = 0;
    if (have_adj) {
        prc = emit_pdb_line_query(&tmp, (const uint8_t *)cand,
                                  strlen(cand), rva);
        if (prc == AN_OK)
            found = tmp.data && tmp.len >= 12
                && memmem(tmp.data, tmp.len, "\"found\":true", 12) != NULL;
    }
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, m.plus ? "PE32+" : "PE32", m.plus ? 5 : 4);
    buf_hex_field(out, "va", va, &f);
    buf_hex_field(out, "rva", rva, &f);
    buf_bool_field(out, "available", have_adj && prc == AN_OK, &f);
    buf_bool_field(out, "found", found, &f);
    fmt_pe_emit_pdb_obj(out, &m, &dbg, &f);
    if (!dbg.has_debug_dir) {
        buf_key(out, "reason", &f);
        buf_json_cstr(out, "no_debug_directory", strlen("no_debug_directory"));
    } else if (!dbg.has_pdb && !dbg.embedded_pdb) {
        buf_key(out, "reason", &f);
        buf_json_cstr(out, "no_pdb_reference", strlen("no_pdb_reference"));
    } else if (have_adj && prc == AN_OK) {
        buf_key(out, "source", &f);
        buf_json_cstr(out, "adjacent_pdb", strlen("adjacent_pdb"));
        buf_str_field(out, "pdb_path", (const uint8_t *)cand,
                      strlen(cand), &f);
        buf_key(out, "pdb_line", &f);
        buf_put(out, tmp.data ? tmp.data : (const uint8_t *)"", tmp.len);
    } else if (have_adj) {
        buf_key(out, "reason", &f);
        buf_json_cstr(out, "pdb_parse_failed", strlen("pdb_parse_failed"));
    } else {
        buf_key(out, "reason", &f);
        if (dbg.embedded_pdb)
            buf_json_cstr(out, "embedded_pdb_unsupported",
                          strlen("embedded_pdb_unsupported"));
        else
            buf_json_cstr(out, "adjacent_pdb_not_found",
                          strlen("adjacent_pdb_not_found"));
    }
    free(tmp.data);
    buf_ch(out, '}');
    fmt_close_map(map, sz);
    return AN_OK;
}

static int emit_fmt_pe_debuginfo(Buf *out, const uint8_t *path, size_t path_len)
{
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    PeMeta m;
    if (!pe_parse_meta(map, sz, &m)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    FmtPeDebug dbg;
    fmt_pe_parse_debug(&m, &dbg);
    char cand[4096];
    int have_adj = fmt_pe_find_adjacent_pdb(path, path_len, &dbg,
                                            cand, sizeof cand);
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, m.plus ? "PE32+" : "PE32", m.plus ? 5 : 4);
    buf_bool_field(out, "build_id_present", 0, &f);
    buf_bool_field(out, "has_debuglink", 0, &f);
    buf_bool_field(out, "has_debugaltlink", 0, &f);
    buf_bool_field(out, "opt_in", getenv("REX_DEBUGINFOD") != NULL
                   || getenv("REX_DEBUGINFOD_DIR") != NULL, &f);
    buf_bool_field(out, "debug_valid", dbg.has_pdb, &f);
    buf_bool_field(out, "alt_valid", 0, &f);
    buf_bool_field(out, "dwo_valid", 0, &f);
    buf_bool_field(out, "available", dbg.has_pdb || dbg.embedded_pdb || have_adj, &f);
    buf_key(out, "source", &f);
    buf_json_cstr(out, "pe_debug_directory", strlen("pe_debug_directory"));
    fmt_pe_emit_pdb_obj(out, &m, &dbg, &f);
    if (dbg.has_pdb) {
        buf_str_field(out, "pdb_path", dbg.pdb, dbg.pdb_len, &f);
        buf_dec_field(out, "pdb_age", dbg.pdb_age, &f);
        if (dbg.has_guid)
            buf_str_field(out, "pdb_guid", (const uint8_t *)dbg.guid,
                          strlen(dbg.guid), &f);
        buf_hex_field(out, "pdb_rva", dbg.pdb_rva, &f);
    }
    if (have_adj) {
        buf_key(out, "adjacent_pdb", &f);
        buf_ch(out, '{');
        int af = 1;
        buf_bool_field(out, "found", 1, &af);
        buf_str_field(out, "path", (const uint8_t *)cand, strlen(cand), &af);
        buf_ch(out, '}');
    } else {
        buf_key(out, "adjacent_pdb", &f);
        buf_ch(out, '{');
        int af = 1;
        buf_bool_field(out, "found", 0, &af);
        buf_ch(out, '}');
        buf_key(out, "reason", &f);
        const char *why = !dbg.has_debug_dir ? "no_debug_directory"
            : dbg.embedded_pdb ? "embedded_pdb_unsupported"
            : dbg.has_pdb ? "adjacent_pdb_not_found" : "no_pdb_reference";
        buf_json_cstr(out, why, strlen(why));
    }
    buf_ch(out, '}');
    fmt_close_map(map, sz);
    return AN_OK;
}

static int emit_fmt_pe_inline(Buf *out, const uint8_t *path, size_t path_len,
                              uint64_t va)
{
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    PeMeta m;
    if (!pe_parse_meta(map, sz, &m)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    FmtPeDebug dbg;
    fmt_pe_parse_debug(&m, &dbg);
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, m.plus ? "PE32+" : "PE32", m.plus ? 5 : 4);
    buf_hex_field(out, "va", va, &f);
    buf_bool_field(out, "available", 0, &f);
    buf_bool_field(out, "found", 0, &f);
    buf_key(out, "items", &f);
    buf_lit(out, "[]");
    buf_key(out, "frames", &f);
    buf_lit(out, "[]");
    buf_key(out, "reason", &f);
    if (dbg.has_pdb || dbg.embedded_pdb)
        buf_json_cstr(out, "pe_pdb_inline_unsupported", strlen("pe_pdb_inline_unsupported"));
    else
        buf_json_cstr(out, "no_dwarf_inline", strlen("no_dwarf_inline"));
    buf_ch(out, '}');
    fmt_close_map(map, sz);
    return AN_OK;
}

static int emit_fmt_pe_resolve(Buf *out, const uint8_t *path, size_t path_len,
                               uint64_t cursor, uint64_t limit,
                               const uint8_t *filter, size_t filter_len)
{
    if (limit == 0 || limit > 256) limit = 64;
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    PeMeta m;
    if (!pe_parse_meta(map, sz, &m)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    FmtPeImports imps;
    fmt_pe_collect_imports(&m, &imps);
    if (cursor > imps.count) {
        fmt_pe_imports_free(&imps);
        fmt_close_map(map, sz);
        return AN_ERR_CURSOR;
    }
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, m.plus ? "PE32+" : "PE32", m.plus ? 5 : 4);
    buf_key(out, "items", &f);
    buf_ch(out, '[');
    uint64_t emitted = 0, next = 0;
    int has_next = 0, first = 1;
    for (uint64_t i = cursor; i < imps.count; ++i) {
        const FmtPeImport *r = &imps.items[i];
        const uint8_t *nm = r->name ? r->name : (const uint8_t *)"";
        size_t nl = r->name ? r->name_len : 0;
        if (filter_len) {
            if (!nm || nl < filter_len) continue;
            if (!memmem(nm, nl, filter, filter_len)) continue;
        }
        if (emitted >= limit) { has_next = 1; next = i; break; }
        if (!first) buf_ch(out, ',');
        first = 0;
        emitted++;
        buf_ch(out, '{');
        int xf = 1;
        buf_dec_field(out, "index", i, &xf);
        buf_dec_field(out, "symbol_index", i, &xf);
        if (r->is_ord) {
            buf_dec_field(out, "ordinal", r->ordinal, &xf);
        } else {
            buf_str_field(out, "name", nm, nl, &xf);
            buf_dec_field(out, "hint", r->hint, &xf);
        }
        buf_str_field(out, "library", r->dll ? r->dll : (const uint8_t *)"",
                      r->dll_len, &xf);
        buf_str_field(out, "dll", r->dll ? r->dll : (const uint8_t *)"",
                      r->dll_len, &xf);
        buf_bool_field(out, "resolved", 1, &xf);
        buf_key(out, "resolved_type", &xf);
        buf_json_cstr(out, "import", strlen("import"));
        buf_bool_field(out, "delay", r->delay, &xf);
        buf_bool_field(out, "ordinal_import", r->is_ord, &xf);
        buf_hex_field(out, "iat_rva", r->iat_rva, &xf);
        buf_hex_field(out, "iat_va", r->iat_va, &xf);
        buf_hex_field(out, "slot", r->iat_va, &xf);
        buf_hex_field(out, "slot_address", r->iat_va, &xf);
        buf_hex_field(out, "import_slot", r->iat_va, &xf);
        buf_hex_field(out, "int_rva", r->int_rva, &xf);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_key(out, "stop_reason", &f);
    buf_json_cstr(out, has_next ? "page_limit" : "end", has_next ? 10 : 3);
    if (has_next) {
        buf_key(out, "next_cursor", &f);
        buf_hex_str(out, next);
    }
    buf_bool_field(out, "truncated", imps.truncated, &f);
    buf_ch(out, '}');
    fmt_pe_imports_free(&imps);
    fmt_close_map(map, sz);
    return AN_OK;
}

static int emit_fmt_pe_deps(Buf *out, const uint8_t *path, size_t path_len,
                            uint64_t limit)
{
    if (limit == 0 || limit > 256) limit = 64;
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    PeMeta m;
    if (!pe_parse_meta(map, sz, &m)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    FmtPeImports imps;
    fmt_pe_collect_imports(&m, &imps);
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, m.plus ? "PE32+" : "PE32", m.plus ? 5 : 4);
    buf_key(out, "items", &f);
    buf_ch(out, '[');
    uint64_t rows = 0;
    int first = 1, truncated = imps.truncated;
    uint8_t *seen = calloc(imps.count ? imps.count : 1, 1);
    for (size_t i = 0; i < imps.count; ++i) {
        if (!seen || seen[i]) continue;
        const uint8_t *dll = imps.items[i].dll;
        size_t dl = imps.items[i].dll_len;
        uint64_t total = 0, delay = 0;
        for (size_t j = i; j < imps.count; ++j) {
            if (seen && seen[j]) continue;
            if (imps.items[j].dll_len == dl
                && (!dl || memcmp(imps.items[j].dll, dll, dl) == 0)) {
                if (seen) seen[j] = 1;
                total++;
                if (imps.items[j].delay) delay++;
            }
        }
        if (rows >= limit) { truncated = 1; break; }
        if (!first) buf_ch(out, ',');
        first = 0;
        rows++;
        buf_ch(out, '{');
        int xf = 1;
        buf_str_field(out, "name", dll ? dll : (const uint8_t *)"", dl, &xf);
        buf_key(out, "kind", &xf);
        if (delay && delay == total)
            buf_json_cstr(out, "delay_import", strlen("delay_import"));
        else
            buf_json_cstr(out, "import", strlen("import"));
        buf_dec_field(out, "imports", total, &xf);
        buf_dec_field(out, "delay_imports", delay, &xf);
        buf_bool_field(out, "found", 0, &xf);
        buf_bool_field(out, "valid", 1, &xf);
        buf_key(out, "requested_by", &xf);
        buf_json_cstr(out, "main", strlen("main"));
        buf_dec_field(out, "depth", 0, &xf);
        buf_ch(out, '}');
    }
    free(seen);
    buf_ch(out, ']');
    buf_dec_field(out, "count", rows, &f);
    buf_bool_field(out, "truncated", truncated, &f);
    buf_ch(out, '}');
    fmt_pe_imports_free(&imps);
    fmt_close_map(map, sz);
    return AN_OK;
}

/* Generic bounded BTF/CTF/Go readers over a format section blob. */
typedef struct {
    const uint8_t *data;
    size_t size;
    uint64_t addr;
    const uint8_t *text;
    size_t text_size;
    uint64_t text_addr;
} FmtSection;

static int fmt_emit_btf_section(Buf *out, const FmtSection *sec, uint64_t cursor,
                                uint64_t limit, const uint8_t *filter,
                                size_t flen, const char *fmt_name)
{
    if (limit == 0 || limit > 512) limit = 64;
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, fmt_name, strlen(fmt_name));
    buf_key(out, "source", &f);
    buf_json_cstr(out, "BTF", strlen("BTF"));
    if (!sec || !sec->data || sec->size < 24 || rex_rd16(sec->data) != 0xeb9f) {
        buf_bool_field(out, "present", 0, &f);
        buf_bool_field(out, "available", 0, &f);
        buf_key(out, "items", &f);
        buf_lit(out, "[]");
        buf_dec_field(out, "count", 0, &f);
        buf_key(out, "stop_reason", &f);
        buf_json_cstr(out, "end", strlen("end"));
        buf_key(out, "reason", &f);
        if (sec) buf_json_cstr(out, "invalid_btf_header", 18);
        else buf_json_cstr(out, "no_btf_section", 14);
        buf_ch(out, '}');
        return AN_OK;
    }
    const uint8_t *s = sec->data;
    size_t sz = sec->size;
    uint32_t hdr_len = rex_rd32(s + 4);
    uint32_t type_off = rex_rd32(s + 8), type_len = rex_rd32(s + 12);
    uint32_t str_off = rex_rd32(s + 16), str_len = rex_rd32(s + 20);
    if (hdr_len < 24 || hdr_len > sz || type_off > sz - hdr_len
        || type_len > sz - hdr_len - type_off || str_off > sz - hdr_len
        || str_len > sz - hdr_len - str_off) {
        buf_bool_field(out, "present", 0, &f);
        buf_bool_field(out, "available", 0, &f);
        buf_key(out, "items", &f);
        buf_lit(out, "[]");
        buf_dec_field(out, "count", 0, &f);
        buf_key(out, "stop_reason", &f);
        buf_json_cstr(out, "end", strlen("end"));
        buf_key(out, "reason", &f);
        buf_json_cstr(out, "invalid_btf_layout", strlen("invalid_btf_layout"));
        buf_ch(out, '}');
        return AN_OK;
    }
    buf_bool_field(out, "present", 1, &f);
    buf_bool_field(out, "available", 1, &f);
    const uint8_t *types = s + hdr_len + type_off;
    const uint8_t *types_end = types + type_len;
    const uint8_t *strs = s + hdr_len + str_off;
    size_t strsz = str_len;
    const uint8_t *p = types;
    uint64_t idx = 0, emitted = 0, matched = 0;
    int more = 0;
    buf_key(out, "items", &f);
    buf_ch(out, '[');
    while (p + 12 <= types_end) {
        if (idx >= 200000) break;
        uint32_t name_off = rex_rd32(p);
        uint32_t info = rex_rd32(p + 4);
        uint32_t sz_or_type = rex_rd32(p + 8);
        uint32_t kind = (info >> 24) & 0x1f;
        uint32_t vlen = info & 0xffff;
        int extra = btf_extra_size(kind, vlen);
        if (extra < 0 || (size_t)(types_end - (p + 12)) < (size_t)extra)
            break;
        const uint8_t *nm = strs;
        size_t nl = 0;
        if (name_off < strsz) {
            const uint8_t *q = strs + name_off;
            size_t rest = strsz - name_off;
            const uint8_t *nul = memchr(q, 0, rest);
            nl = nul ? (size_t)(nul - q) : rest;
            nm = q;
        }
        int match = flen == 0 || (nl >= flen && memmem(nm, nl, filter, flen));
        if (match) {
            if (cursor > 0) {
                cursor--;
            } else if (emitted < limit) {
                if (emitted) buf_ch(out, ',');
                buf_ch(out, '{');
                int xf = 1;
                buf_dec_field(out, "id", idx + 1, &xf);
                buf_key(out, "kind", &xf);
                const char *kn = btf_kind_name(kind);
                buf_json_cstr(out, kn, strlen(kn));
                buf_str_field(out, "name", nm, nl, &xf);
                buf_hex_field(out, "size_or_type", sz_or_type, &xf);
                if (vlen) buf_dec_field(out, "vlen", vlen, &xf);
                if (kind == 4 || kind == 5) {
                    buf_key(out, "members", &xf);
                    buf_ch(out, '[');
                    const uint8_t *mp = p + 12;
                    for (uint32_t mi = 0; mi < vlen && mi < 256; ++mi, mp += 12) {
                        if (mi) buf_ch(out, ',');
                        uint32_t mo = rex_rd32(mp);
                        const uint8_t *mn = strs;
                        size_t mnl = 0;
                        if (mo < strsz) {
                            const uint8_t *q = strs + mo;
                            const uint8_t *nul = memchr(q, 0, strsz - mo);
                            mnl = nul ? (size_t)(nul - q) : strsz - mo;
                            mn = q;
                        }
                        buf_ch(out, '{');
                        int mf = 1;
                        buf_str_field(out, "name", mn, mnl, &mf);
                        buf_dec_field(out, "type", rex_rd32(mp + 4), &mf);
                        uint32_t bo = rex_rd32(mp + 8);
                        if (info & 0x80000000u) {
                            buf_dec_field(out, "bit_size", bo >> 24, &mf);
                            buf_dec_field(out, "bit_offset", bo & 0xffffffu, &mf);
                        } else {
                            buf_dec_field(out, "offset_bits", bo, &mf);
                        }
                        buf_ch(out, '}');
                    }
                    buf_ch(out, ']');
                } else if (kind == 6 || kind == 19) {
                    buf_key(out, "enumerators", &xf);
                    buf_ch(out, '[');
                    const uint8_t *ep = p + 12;
                    for (uint32_t ei = 0; ei < vlen && ei < 256; ++ei) {
                        if (ei) buf_ch(out, ',');
                        uint32_t eo = rex_rd32(ep);
                        const uint8_t *en = strs;
                        size_t enl = 0;
                        if (eo < strsz) {
                            const uint8_t *q = strs + eo;
                            const uint8_t *nul = memchr(q, 0, strsz - eo);
                            enl = nul ? (size_t)(nul - q) : strsz - eo;
                            en = q;
                        }
                        buf_ch(out, '{');
                        int ef = 1;
                        buf_str_field(out, "name", en, enl, &ef);
                        if (kind == 6) {
                            buf_i64_field(out, "value", (int32_t)rex_rd32(ep + 4), &ef);
                            ep += 8;
                        } else {
                            buf_i64_field(out, "value", (int64_t)rex_rd64(ep + 4), &ef);
                            ep += 12;
                        }
                        buf_ch(out, '}');
                    }
                    buf_ch(out, ']');
                } else if (kind == 13) {
                    buf_key(out, "params", &xf);
                    buf_ch(out, '[');
                    const uint8_t *pp = p + 12;
                    for (uint32_t pi = 0; pi < vlen && pi < 256; ++pi, pp += 8) {
                        if (pi) buf_ch(out, ',');
                        uint32_t po = rex_rd32(pp);
                        const uint8_t *pn = strs;
                        size_t pnl = 0;
                        if (po < strsz) {
                            const uint8_t *q = strs + po;
                            const uint8_t *nul = memchr(q, 0, strsz - po);
                            pnl = nul ? (size_t)(nul - q) : strsz - po;
                            pn = q;
                        }
                        buf_ch(out, '{');
                        int pf = 1;
                        buf_str_field(out, "name", pn, pnl, &pf);
                        buf_dec_field(out, "type", rex_rd32(pp + 4), &pf);
                        buf_ch(out, '}');
                    }
                    buf_ch(out, ']');
                }
                buf_ch(out, '}');
                emitted++;
            } else {
                more = 1;
            }
            matched++;
        }
        p += 12 + extra;
        idx++;
    }
    buf_ch(out, ']');
    buf_dec_field(out, "count", matched, &f);
    buf_key(out, "stop_reason", &f);
    buf_json_cstr(out, more ? "page_limit" : "end", more ? 10 : 3);
    if (more) {
        buf_key(out, "next_cursor", &f);
        buf_hex_str(out, emitted);
    }
    buf_ch(out, '}');
    return AN_OK;
}

static int fmt_emit_ctf_section(Buf *out, const FmtSection *sec,
                                const char *fmt_name)
{
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, fmt_name, strlen(fmt_name));
    buf_key(out, "source", &f);
    buf_json_cstr(out, "CTF", strlen("CTF"));
    if (!sec || !sec->data || sec->size < 24) {
        buf_bool_field(out, "present", 0, &f);
        buf_bool_field(out, "available", 0, &f);
        buf_key(out, "items", &f);
        buf_lit(out, "[]");
        buf_dec_field(out, "count", 0, &f);
        buf_key(out, "reason", &f);
        if (sec) buf_json_cstr(out, "invalid_ctf_header", 18);
        else buf_json_cstr(out, "no_ctf_section", 14);
        buf_ch(out, '}');
        return AN_OK;
    }
    const uint8_t *s = sec->data;
    size_t sz = sec->size;
    int be = 0;
    uint16_t magic = rex_rd16(s);
    if (magic != 0xdff2) {
        uint16_t mbe = (uint16_t)((s[0] << 8) | s[1]);
        if (mbe == 0xdff2) { be = 1; magic = mbe; }
        else if (magic == 0xdffa || mbe == 0xdffa) {
            magic = 0xdffa;
            be = (mbe == 0xdffa);
        } else {
            buf_bool_field(out, "present", 0, &f);
            buf_bool_field(out, "available", 0, &f);
            buf_key(out, "items", &f);
            buf_lit(out, "[]");
            buf_dec_field(out, "count", 0, &f);
            buf_key(out, "reason", &f);
            buf_json_cstr(out, "invalid_ctf_magic", strlen("invalid_ctf_magic"));
            buf_ch(out, '}');
            return AN_OK;
        }
    }
    uint8_t version = s[2], flags = s[3];
    uint64_t off_type = 0, off_str = 0, str_len = 0;
    if (magic == 0xdff2 && version >= 4 && sz >= 52) {
        off_type = feature_rd32(s + 40, be);
        off_str = feature_rd32(s + 44, be);
        str_len = feature_rd32(s + 48, be);
    } else if (magic == 0xdff2 && version >= 2 && sz >= 40) {
        off_type = feature_rd32(s + 28, be);
        off_str = feature_rd32(s + 32, be);
        str_len = feature_rd32(s + 36, be);
    } else if (magic == 0xdffa && sz >= 24) {
        off_type = be ? (uint16_t)((s[12] << 8) | s[13]) : rex_rd16(s + 12);
        off_str = be ? (uint16_t)((s[14] << 8) | s[15]) : rex_rd16(s + 14);
        str_len = be ? (uint16_t)((s[16] << 8) | s[17]) : rex_rd16(s + 16);
    }
    if (off_str > sz) {
        off_str = 0;
        str_len = 0;
    }
    if (str_len == 0 || str_len > sz - off_str) str_len = sz - off_str;
    buf_bool_field(out, "present", 1, &f);
    buf_bool_field(out, "available", 1, &f);
    buf_hex_field(out, "magic", magic, &f);
    buf_dec_field(out, "version", version, &f);
    buf_hex_field(out, "flags", flags, &f);
    buf_bool_field(out, "big_endian", be, &f);
    buf_hex_field(out, "type_offset", off_type, &f);
    buf_hex_field(out, "string_offset", off_str, &f);
    buf_key(out, "items", &f);
    buf_ch(out, '[');
    const uint8_t *strs = s + off_str;
    size_t pos = 0, ns = 0;
    if (pos < str_len && strs[pos] == 0) pos++;
    while (pos < str_len && ns < 256) {
        size_t start = pos;
        while (pos < str_len && strs[pos]) pos++;
        if (ns) buf_ch(out, ',');
        buf_ch(out, '{');
        int sf = 1;
        buf_dec_field(out, "index", ns, &sf);
        buf_str_field(out, "string", strs + start, pos - start, &sf);
        buf_ch(out, '}');
        ns++;
        if (pos < str_len) pos++;
    }
    buf_ch(out, ']');
    buf_dec_field(out, "count", ns, &f);
    buf_dec_field(out, "string_count", ns, &f);
    buf_dec_field(out, "type_bytes", off_type <= sz ? (sz - off_type) : 0, &f);
    buf_ch(out, '}');
    return AN_OK;
}

static int fmt_emit_go_section(Buf *out, const FmtSection *sec,
                               uint64_t cursor, uint64_t limit,
                               const uint8_t *filter, size_t flen,
                               const char *fmt_name)
{
    if (limit == 0 || limit > 512) limit = 64;
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, fmt_name, strlen(fmt_name));
    buf_key(out, "source", &f);
    buf_json_cstr(out, "gopclntab", strlen("gopclntab"));
    if (!sec || !sec->data || sec->size < 72) {
        buf_bool_field(out, "present", 0, &f);
        buf_key(out, "items", &f);
        buf_lit(out, "[]");
        buf_dec_field(out, "count", 0, &f);
        buf_key(out, "stop_reason", &f);
        buf_json_cstr(out, "end", strlen("end"));
        buf_key(out, "reason", &f);
        if (sec) buf_json_cstr(out, "invalid_pclntab", 15);
        else buf_json_cstr(out, "no_go_pclntab", 13);
        buf_ch(out, '}');
        return AN_OK;
    }
    const uint8_t *p = sec->data;
    size_t sz = sec->size;
    uint32_t magic = rex_rd32(p);
    if (magic != 0xfffffff1u && magic != 0xfffffff0u && magic != 0xfffffffa
        && magic != 0xfffffffbu) {
        buf_bool_field(out, "present", 0, &f);
        buf_key(out, "items", &f);
        buf_lit(out, "[]");
        buf_dec_field(out, "count", 0, &f);
        buf_key(out, "stop_reason", &f);
        buf_json_cstr(out, "end", strlen("end"));
        buf_key(out, "reason", &f);
        buf_json_cstr(out, "unrecognized_pclntab", strlen("unrecognized_pclntab"));
        buf_ch(out, '}');
        return AN_OK;
    }
    uint64_t nfunc = rex_rd64(p + 8);
    uint64_t text_start = rex_rd64(p + 24);
    uint64_t funcname_off = rex_rd64(p + 32);
    uint64_t pcln_off = rex_rd64(p + 64);
    if (nfunc > 500000) nfunc = 500000;
    if (funcname_off >= sz || pcln_off >= sz || pcln_off > sz - 8) {
        buf_bool_field(out, "present", 1, &f);
        buf_key(out, "items", &f);
        buf_lit(out, "[]");
        buf_dec_field(out, "count", 0, &f);
        buf_key(out, "stop_reason", &f);
        buf_json_cstr(out, "end", strlen("end"));
        buf_key(out, "reason", &f);
        buf_json_cstr(out, "invalid_pclntab_layout", strlen("invalid_pclntab_layout"));
        buf_ch(out, '}');
        return AN_OK;
    }
    if (!text_start && sec->text && sec->text_size)
        text_start = sec->text_addr;
    if (nfunc > (sz - pcln_off) / 8)
        nfunc = (sz - pcln_off) / 8;
    buf_bool_field(out, "present", 1, &f);
    buf_hex_field(out, "magic", magic, &f);
    buf_key(out, "items", &f);
    buf_ch(out, '[');
    uint64_t emitted = 0, matched = 0;
    int more = 0;
    for (uint64_t i = 0; i < nfunc; ++i) {
        uint64_t ft = pcln_off + i * 8;
        if (ft + 8 > sz) break;
        uint32_t entryoff = rex_rd32(p + ft);
        uint32_t funcoff = rex_rd32(p + ft + 4);
        uint64_t fo = pcln_off + funcoff;
        if (fo + 8 > sz) continue;
        int32_t nameoff = (int32_t)rex_rd32(p + fo + 4);
        if (nameoff < 0 || funcname_off + (uint64_t)nameoff >= sz)
            continue;
        const uint8_t *nm = p + funcname_off + (uint64_t)nameoff;
        size_t nl = 0;
        while (funcname_off + (uint64_t)nameoff + nl < sz && nm[nl] && nl < 512) nl++;
        if (flen && !(nl >= flen && memmem(nm, nl, filter, flen) != NULL))
            continue;
        if (matched++ < cursor) continue;
        if (emitted >= limit) { more = 1; continue; }
        if (emitted) buf_ch(out, ',');
        buf_ch(out, '{');
        int xf = 1;
        buf_dec_field(out, "index", i, &xf);
        buf_str_field(out, "name", nm, nl, &xf);
        buf_hex_field(out, "entry", text_start + entryoff, &xf);
        buf_hex_field(out, "entry_offset", entryoff, &xf);
        buf_ch(out, '}');
        emitted++;
    }
    buf_ch(out, ']');
    buf_dec_field(out, "count", matched, &f);
    buf_key(out, "stop_reason", &f);
    buf_json_cstr(out, more ? "page_limit" : "end", more ? 10 : 3);
    if (more) {
        buf_key(out, "next_cursor", &f);
        buf_hex_str(out, cursor + emitted);
    }
    buf_ch(out, '}');
    return AN_OK;
}
