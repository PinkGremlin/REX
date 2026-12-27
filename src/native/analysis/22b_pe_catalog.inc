/* Catalog views for PE images: sections, imports, exports/symbols, functions. */

static int pe_catalog_name_match(const uint8_t *nm, size_t nl,
                                 const uint8_t *filter, size_t flen)
{
    if (!flen) return 1;
    return nl == flen && memcmp(nm, filter, flen) == 0;
}

static void coff_cat_section_bases(const uint8_t *map, const CoffInfo *ci,
                                   uint64_t *bases, uint8_t *execs)
{
    uint64_t next = 0x10000000ull;
    for (uint16_t i = 0; i < ci->nsecs && i < 512; ++i) {
        const uint8_t *sh = map + ci->secoff + (uint64_t)i * 40;
        uint32_t vsize = rex_rd32(sh + 8), rawsz = rex_rd32(sh + 16);
        uint32_t chars = rex_rd32(sh + 36);
        next = (next + 15) & ~(uint64_t)15;
        bases[i] = next;
        execs[i] = ((chars & 0x20000000u) || (chars & 0x00000020u)) ? 1 : 0;
        uint64_t span = rawsz > vsize ? rawsz : vsize;
        if (!span) span = 16;
        next += span;
    }
}

static int emit_coff_cat_sections(Buf *out, const uint8_t *map, size_t sz,
                                  const CoffInfo *ci, uint64_t cursor,
                                  uint64_t limit, const uint8_t *name,
                                  size_t name_len)
{
    uint64_t bases[512] = {0};
    uint8_t execs[512] = {0};
    coff_cat_section_bases(map, ci, bases, execs);
    if (cursor > ci->nsecs) return AN_ERR_CURSOR;
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "items", &f);
    buf_ch(out, '[');
    uint64_t emitted = 0, more = 0, next = 0;
    int first = 1;
    for (uint64_t i = cursor; i < ci->nsecs; ++i) {
        const uint8_t *sh = map + ci->secoff + i * 40;
        char ntmp[256];
        const uint8_t *nm = NULL;
        size_t nl = 0;
        coff_sec_name(ci, (uint32_t)i, &nm, &nl, ntmp, sizeof ntmp);
        if (!pe_catalog_name_match(nm, nl, name, name_len)) continue;
        if (emitted >= limit) { more = 1; next = i; break; }
        uint32_t vsize = rex_rd32(sh + 8), rawsz = rex_rd32(sh + 16);
        uint32_t rawoff = rex_rd32(sh + 20), chars = rex_rd32(sh + 36);
        int flags = (chars & 0x80000000u ? 1 : 0)
                  | (chars & 0x40000000u ? 2 : 0)
                  | (chars & 0x20000000u ? 4 : 0);
        if (!first) buf_ch(out, ',');
        first = 0;
        emitted++;
        buf_ch(out, '{');
        int xf = 1;
        buf_dec_field(out, "index", i, &xf);
        buf_str_field(out, "name", nm, nl, &xf);
        buf_dec_field(out, "section_type", rawsz ? 1 : 8, &xf);
        buf_hex_field(out, "flags", (uint64_t)flags, &xf);
        buf_hex_field(out, "size", rawsz ? rawsz : vsize, &xf);
        buf_hex_field(out, "virtual_size", vsize, &xf);
        buf_hex_field(out, "virtual_address", bases[i], &xf);
        buf_hex_field(out, "raw_offset", rawoff, &xf);
        buf_hex_field(out, "raw_size", rawsz, &xf);
        if (rawsz) buf_hex_field(out, "file_offset", rawoff, &xf);
        buf_hex_field(out, "va", bases[i], &xf);
        buf_hex_field(out, "characteristics", chars, &xf);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    if (more) { buf_key(out, "next_cursor", &f); buf_hex_str(out, next); }
    buf_key(out, "stop_reason", &f);
    buf_json_cstr(out, more ? "page_limit" : "end", more ? 10 : 3);
    buf_ch(out, '}');
    return AN_OK;
}

static int emit_coff_cat_items(Buf *out, const uint8_t *map, size_t sz,
                               const CoffInfo *ci, uint64_t cursor,
                               uint64_t limit, const uint8_t *name,
                               size_t name_len, int functions_only)
{
    uint64_t bases[512] = {0};
    uint8_t execs[512] = {0};
    coff_cat_section_bases(map, ci, bases, execs);
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "items", &f);
    buf_ch(out, '[');
    uint64_t row = 0, emitted = 0, more = 0, next = 0;
    int first = 1;
    if (ci->symptr && ci->nsyms) {
        for (uint32_t i = 0; i < ci->nsyms; ) {
            const uint8_t *sym = map + ci->symptr + (uint64_t)i * 18;
            uint8_t aux = sym[17];
            uint8_t cls = sym[16];
            uint16_t ty = rex_rd16(sym + 14);
            int16_t secnum = (int16_t)rex_rd16(sym + 12);
            uint32_t val = rex_rd32(sym + 8);
            if (cls != 3 && cls != 103) {
                if (!functions_only || (secnum > 0 && secnum <= (int16_t)ci->nsecs
                                        && secnum <= 512 && execs[secnum - 1]
                                        && (ty & 0x20))) {
                    char ntmp[16];
                    const uint8_t *nm = NULL;
                    size_t nl = 0;
                    coff_sym_name(ci, sym, &nm, &nl, ntmp, sizeof ntmp);
                    if (nm && nl) {
                        if (functions_only) {
                            int is_fn = secnum > 0 && secnum <= (int16_t)ci->nsecs
                                     && secnum <= 512 && execs[secnum - 1]
                                     && (ty & 0x20);
                            if (!is_fn) { i += 1u + aux; continue; }
                        }
                        uint64_t ridx = row++;
                        if (ridx >= cursor
                            && pe_catalog_name_match(nm, nl, name, name_len)) {
                            if (emitted >= limit) {
                                if (!more) next = ridx;
                                more = 1;
                            } else {
                                uint64_t va = 0;
                                if (secnum > 0 && secnum <= (int16_t)ci->nsecs && secnum <= 512)
                                    va = bases[secnum - 1] + val;
                                if (!first) buf_ch(out, ',');
                                first = 0;
                                emitted++;
                                buf_ch(out, '{');
                                int xf = 1;
                                buf_dec_field(out, "index", ridx, &xf);
                                buf_str_field(out, "name", nm, nl, &xf);
                                buf_hex_field(out, "value", va, &xf);
                                if (!functions_only) {
                                    buf_hex_field(out, "size", 0, &xf);
                                    buf_dec_field(out, "section", secnum > 0 ? (uint64_t)secnum : 0, &xf);
                                    buf_key(out, "table", &xf);
                                    buf_json_cstr(out, secnum == 0 ? "undefined" : "symbol",
                                                  secnum == 0 ? 9 : 6);
                                    buf_dec_field(out, "binding", cls == 2 ? 1 : 0, &xf);
                                    buf_dec_field(out, "symbol_type", (ty & 0x20) ? 2 : 0, &xf);
                                } else {
                                    buf_hex_field(out, "size", 0, &xf);
                                    buf_key(out, "table", &xf);
                                    buf_json_cstr(out, "symbol", 6);
                                    buf_dec_field(out, "binding", 1, &xf);
                                    buf_dec_field(out, "symbol_type", 2, &xf);
                                    buf_dec_field(out, "section", secnum > 0 ? (uint64_t)secnum : 0, &xf);
                                }
                                buf_ch(out, '}');
                            }
                        }
                    }
                }
            }
            i += 1u + aux;
        }
    }
    buf_ch(out, ']');
    if (more) { buf_key(out, "next_cursor", &f); buf_hex_str(out, next); }
    buf_key(out, "stop_reason", &f);
    buf_json_cstr(out, more ? "page_limit" : "end", more ? 10 : 3);
    buf_ch(out, '}');
    (void)sz;
    return AN_OK;
}

static int emit_image_sections_query(Buf *out, const uint8_t *path, size_t path_len,
                                     uint64_t cursor, uint64_t limit,
                                     const uint8_t *name, size_t name_len)
{
    if (limit == 0) limit = 64;
    if (limit > 4096) limit = 4096;
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    PeMeta m;
    if (!pe_parse_meta(map, sz, &m)) {
        CoffInfo ci;
        if (coff_open(map, sz, &ci)) {
            int cr = emit_coff_cat_sections(out, map, sz, &ci, cursor, limit, name, name_len);
            fmt_close_map(map, sz);
            return cr;
        }
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    if (cursor > m.nsecs) { fmt_close_map(map, sz); return AN_ERR_CURSOR; }
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "items", &f);
    buf_ch(out, '[');
    uint64_t emitted = 0, more = 0, next = 0;
    int first = 1;
    for (uint64_t i = cursor; i < m.nsecs; ++i) {
        const uint8_t *sh = map + m.secoff + i * 40;
        size_t nl = 0;
        while (nl < 8 && sh[nl]) nl++;
        if (!pe_catalog_name_match(sh, nl, name, name_len))
            continue;
        if (emitted >= limit) { more = 1; next = i; break; }
        uint32_t vsize = rex_rd32(sh + 8), rva = rex_rd32(sh + 12);
        uint32_t rawsz = rex_rd32(sh + 16), rawoff = rex_rd32(sh + 20);
        uint32_t schars = rex_rd32(sh + 36);
        int flags = (schars & 0x80000000u ? 1 : 0)
                  | (schars & 0x40000000u ? 2 : 0)
                  | (schars & 0x20000000u ? 4 : 0);
        if (!first) buf_ch(out, ',');
        first = 0;
        emitted++;
        buf_ch(out, '{');
        int xf = 1;
        buf_dec_field(out, "index", i, &xf);
        buf_str_field(out, "name", sh, nl, &xf);
        buf_dec_field(out, "section_type", rawsz ? 1 : 8, &xf);
        buf_hex_field(out, "flags", (uint64_t)flags, &xf);
        buf_hex_field(out, "size", rawsz ? rawsz : vsize, &xf);
        buf_hex_field(out, "virtual_size", vsize, &xf);
        buf_hex_field(out, "virtual_address", rva, &xf);
        buf_hex_field(out, "raw_offset", rawoff, &xf);
        buf_hex_field(out, "raw_size", rawsz, &xf);
        if (rawsz) buf_hex_field(out, "file_offset", rawoff, &xf);
        buf_hex_field(out, "va", m.image_base + rva, &xf);
        buf_hex_field(out, "characteristics", schars, &xf);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    if (more) { buf_key(out, "next_cursor", &f); buf_hex_str(out, next); }
    buf_key(out, "stop_reason", &f);
    buf_json_cstr(out, more ? "page_limit" : "end", more ? 10 : 3);
    buf_ch(out, '}');
    fmt_close_map(map, sz);
    return AN_OK;
}

static int emit_image_imports_query(Buf *out, const uint8_t *path, size_t path_len,
                                    uint64_t cursor, uint64_t limit,
                                    const uint8_t *name, size_t name_len)
{
    if (limit == 0) limit = 64;
    if (limit > 4096) limit = 4096;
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
    buf_key(out, "items", &f);
    buf_ch(out, '[');
    uint64_t row = 0, emitted = 0, more = 0, next = 0;
    int first = 1;
    if (m.ndirs > 1 && m.dirs[1][0] && m.dirs[1][1]) {
        uint32_t dir_rva = m.dirs[1][0];
        for (uint32_t di = 0; di < 2048 && !more; ++di) {
            uint64_t doff = 0, davail = 0;
            if (!pe_rva_to_offset_local(map, sz, m.secoff, m.nsecs,
                                        dir_rva + di * 20, &doff, &davail)
                || davail < 20) break;
            const uint8_t *d = map + doff;
            uint32_t oft = rex_rd32(d), name_rva = rex_rd32(d + 12), ft = rex_rd32(d + 16);
            if (!oft && !name_rva && !ft) break;
            const uint8_t *dll = NULL;
            size_t dll_len = 0;
            pe_meta_cstr(&m, name_rva, &dll, &dll_len);
            uint32_t thunk_rva = oft ? oft : ft;
            size_t tsz = m.plus ? 8 : 4;
            for (uint32_t ti = 0; ti < 65536; ++ti) {
                uint64_t toff = 0, tavail = 0;
                if (thunk_rva > UINT32_MAX - ti * (uint32_t)tsz
                    || !pe_rva_to_offset_local(map, sz, m.secoff, m.nsecs,
                                               thunk_rva + ti * (uint32_t)tsz,
                                               &toff, &tavail)
                    || tavail < tsz)
                    break;
                uint64_t entry = m.plus ? rex_rd64(map + toff) : rex_rd32(map + toff);
                if (!entry) break;
                int is_ord = m.plus ? (entry >> 63) != 0 : (entry & 0x80000000u) != 0;
                const uint8_t *fn = NULL;
                size_t fnl = 0;
                uint32_t hint = 0, ord = 0;
                char ordbuf[24];
                if (is_ord) {
                    ord = (uint32_t)(entry & 0xffff);
                    snprintf(ordbuf, sizeof ordbuf, "#%u", ord);
                    fn = (const uint8_t *)ordbuf;
                    fnl = strlen(ordbuf);
                } else {
                    uint32_t nrva = (uint32_t)entry;
                    uint64_t noff = 0, navail = 0;
                    if (pe_rva_to_offset_local(map, sz, m.secoff, m.nsecs,
                                               nrva, &noff, &navail) && navail >= 3) {
                        hint = rex_rd16(map + noff);
                        str_at(map, sz, noff + 2, &fn, &fnl);
                        if (fnl > 512) fnl = 512;
                    } else {
                        fn = (const uint8_t *)"";
                        fnl = 0;
                    }
                }
                uint64_t ridx = row++;
                if (ridx < cursor) continue;
                if (!pe_catalog_name_match(fn ? fn : (const uint8_t *)"", fnl,
                                           name, name_len))
                    continue;
                if (emitted >= limit) { more = 1; next = ridx; break; }
                if (!first) buf_ch(out, ',');
                first = 0;
                emitted++;
                buf_ch(out, '{');
                int xf = 1;
                buf_dec_field(out, "index", ridx, &xf);
                buf_str_field(out, "name", fn ? fn : (const uint8_t *)"", fnl, &xf);
                buf_str_field(out, "dll", dll, dll_len, &xf);
                if (is_ord) buf_dec_field(out, "ordinal", ord, &xf);
                else buf_dec_field(out, "hint", hint, &xf);
                buf_hex_field(out, "iat_rva", ft + ti * (uint32_t)tsz, &xf);
                uint64_t iat_va = m.image_base + ft + (uint64_t)ti * tsz;
                buf_hex_field(out, "iat_va", iat_va, &xf);
                buf_key(out, "table", &xf);
                buf_json_cstr(out, "import", 6);
                buf_dec_field(out, "binding", 1, &xf);
                buf_dec_field(out, "symbol_type", 2, &xf);
                buf_dec_field(out, "section", 0, &xf);
                buf_hex_field(out, "value", iat_va, &xf);
                buf_hex_field(out, "size", 0, &xf);
                buf_ch(out, '}');
                if (emitted >= limit) { more = 1; next = row; break; }
            }
        }
    }
    buf_ch(out, ']');
    if (more) { buf_key(out, "next_cursor", &f); buf_hex_str(out, next); }
    buf_key(out, "stop_reason", &f);
    buf_json_cstr(out, more ? "page_limit" : "end", more ? 10 : 3);
    buf_ch(out, '}');
    fmt_close_map(map, sz);
    return AN_OK;
}

static int emit_image_symbols_query(Buf *out, const uint8_t *path, size_t path_len,
                                    uint64_t cursor, uint64_t limit,
                                    const uint8_t *name, size_t name_len)
{
    if (limit == 0) limit = 64;
    if (limit > 4096) limit = 4096;
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    PeMeta m;
    if (!pe_parse_meta(map, sz, &m)) {
        CoffInfo ci;
        if (coff_open(map, sz, &ci)) {
            int cr = emit_coff_cat_items(out, map, sz, &ci, cursor, limit, name, name_len, 0);
            fmt_close_map(map, sz);
            return cr;
        }
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "items", &f);
    buf_ch(out, '[');
    uint64_t row = 0, emitted = 0, more = 0, next = 0;
    int first = 1;
    if (m.ndirs > 0 && m.dirs[0][0] && m.dirs[0][1]) {
        uint32_t drva = m.dirs[0][0], dsz = m.dirs[0][1];
        uint64_t eoff = 0, eavail = 0;
        if (pe_rva_to_offset_local(map, sz, m.secoff, m.nsecs, drva,
                                   &eoff, &eavail) && eavail >= 40) {
            const uint8_t *ed = map + eoff;
            uint32_t nnames = rex_rd32(ed + 24), names_rva = rex_rd32(ed + 32);
            uint32_t ords_rva = rex_rd32(ed + 36), funcs_rva = rex_rd32(ed + 28);
            uint32_t nfuncs = rex_rd32(ed + 20), base = rex_rd32(ed + 16);
            if (nnames > 65535) nnames = 65535;
            if (nfuncs > 65535) nfuncs = 65535;
            for (uint32_t i = 0; i < nnames; ++i) {
                uint64_t noff = 0, navail = 0, ooff = 0, oavail = 0;
                if (!pe_rva_to_offset_local(map, sz, m.secoff, m.nsecs,
                                            names_rva + i * 4, &noff, &navail)
                    || navail < 4)
                    break;
                uint32_t nrva = rex_rd32(map + noff);
                const uint8_t *nm = NULL;
                size_t nl = 0;
                pe_meta_cstr(&m, nrva, &nm, &nl);
                if (!pe_rva_to_offset_local(map, sz, m.secoff, m.nsecs,
                                            ords_rva + i * 2, &ooff, &oavail)
                    || oavail < 2)
                    continue;
                uint16_t ord = rex_rd16(map + ooff);
                if (ord >= nfuncs) continue;
                uint64_t ridx = row++;
                if (ridx < cursor) continue;
                if (!pe_catalog_name_match(nm, nl, name, name_len)) continue;
                if (emitted >= limit) { more = 1; next = ridx; break; }
                uint64_t foff = 0, favail = 0;
                if (!pe_rva_to_offset_local(map, sz, m.secoff, m.nsecs,
                                            funcs_rva + (uint32_t)ord * 4,
                                            &foff, &favail) || favail < 4)
                    continue;
                uint32_t frva = rex_rd32(map + foff);
                if (!first) buf_ch(out, ',');
                first = 0;
                emitted++;
                buf_ch(out, '{');
                int xf = 1;
                buf_dec_field(out, "index", ridx, &xf);
                buf_str_field(out, "name", nm, nl, &xf);
                buf_dec_field(out, "ordinal", (uint64_t)ord + base, &xf);
                buf_key(out, "table", &xf);
                buf_json_cstr(out, "export", 6);
                buf_dec_field(out, "binding", 1, &xf);
                buf_dec_field(out, "symbol_type", 2, &xf);
                buf_dec_field(out, "section", 0, &xf);
                if (frva >= drva && frva - drva < dsz) {
                    const uint8_t *fs = NULL;
                    size_t fl = 0;
                    pe_meta_cstr(&m, frva, &fs, &fl);
                    buf_hex_field(out, "value", 0, &xf);
                    buf_str_field(out, "forwarded", fs, fl, &xf);
                } else {
                    buf_hex_field(out, "value", m.image_base + frva, &xf);
                    buf_hex_field(out, "rva", frva, &xf);
                }
                buf_hex_field(out, "size", 0, &xf);
                buf_ch(out, '}');
                if (emitted >= limit) { more = 1; next = i + 1; break; }
            }
        }
    }
    buf_ch(out, ']');
    if (more) { buf_key(out, "next_cursor", &f); buf_hex_str(out, next); }
    buf_key(out, "stop_reason", &f);
    buf_json_cstr(out, more ? "page_limit" : "end", more ? 10 : 3);
    buf_ch(out, '}');
    fmt_close_map(map, sz);
    return AN_OK;
}

typedef struct {
    uint64_t va, size;
    char name[40];
    const uint8_t *ext_name;
    size_t ext_len;
    const char *table;
} PeCatFunc;

static int pe_cat_func_cmp(const void *a, const void *b)
{
    const PeCatFunc *x = a, *y = b;
    if (x->va < y->va) return -1;
    if (x->va > y->va) return 1;
    return strcmp(x->table, y->table);
}

static void pe_cat_add_func(PeCatFunc *arr, size_t *n, size_t cap,
                            uint64_t va, uint64_t size, const uint8_t *nm,
                            size_t nl, const char *table)
{
    if (!va || *n >= cap) return;
    for (size_t i = 0; i < *n; ++i) {
        if (arr[i].va == va) {
            if (strcmp(table, "export") == 0 && arr[i].ext_name == NULL) {
                arr[i].ext_name = nm;
                arr[i].ext_len = nl;
                arr[i].table = table;
                if (size && !arr[i].size) arr[i].size = size;
            } else if (size > arr[i].size) arr[i].size = size;
            return;
        }
    }
    PeCatFunc *f = &arr[(*n)++];
    memset(f, 0, sizeof *f);
    f->va = va;
    f->size = size;
    f->table = table;
    if (nm && nl <= 39) f->ext_name = nm, f->ext_len = nl;
    if (!f->ext_name) {
        if (va >= 0x10000)
            snprintf(f->name, sizeof f->name, "sub_%llx", (unsigned long long)va);
        else
            snprintf(f->name, sizeof f->name, "sub_%llx", (unsigned long long)va);
    }
}

static int emit_image_functions_query(Buf *out, const uint8_t *path, size_t path_len,
                                      uint64_t cursor, uint64_t limit,
                                      const uint8_t *name, size_t name_len)
{
    if (limit == 0) limit = 64;
    if (limit > 4096) limit = 4096;
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    PeMeta m;
    if (!pe_parse_meta(map, sz, &m)) {
        CoffInfo ci;
        if (coff_open(map, sz, &ci)) {
            int cr = emit_coff_cat_items(out, map, sz, &ci, cursor, limit, name, name_len, 1);
            fmt_close_map(map, sz);
            return cr;
        }
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    size_t cap = 8192, n = 0;
    PeCatFunc *arr = calloc(cap, sizeof *arr);
    if (!arr) { fmt_close_map(map, sz); return AN_ERR_OOM; }
    /* Exports first (names). */
    if (m.ndirs > 0 && m.dirs[0][0] && m.dirs[0][1]) {
        uint32_t drva = m.dirs[0][0], dsz = m.dirs[0][1];
        uint64_t eoff = 0, eavail = 0;
        if (pe_rva_to_offset_local(map, sz, m.secoff, m.nsecs, drva,
                                   &eoff, &eavail) && eavail >= 40) {
            const uint8_t *ed = map + eoff;
            uint32_t nnames = rex_rd32(ed + 24), names_rva = rex_rd32(ed + 32);
            uint32_t ords_rva = rex_rd32(ed + 36), funcs_rva = rex_rd32(ed + 28);
            uint32_t nfuncs = rex_rd32(ed + 20);
            if (nnames > 65535) nnames = 65535;
            if (nfuncs > 65535) nfuncs = 65535;
            for (uint32_t i = 0; i < nnames && n < cap; ++i) {
                uint64_t noff = 0, navail = 0, ooff = 0, oavail = 0;
                if (!pe_rva_to_offset_local(map, sz, m.secoff, m.nsecs,
                                            names_rva + i * 4, &noff, &navail)
                    || navail < 4) break;
                const uint8_t *nm = NULL;
                size_t nl = 0;
                pe_meta_cstr(&m, rex_rd32(map + noff), &nm, &nl);
                if (!pe_rva_to_offset_local(map, sz, m.secoff, m.nsecs,
                                            ords_rva + i * 2, &ooff, &oavail)
                    || oavail < 2) continue;
                uint16_t ord = rex_rd16(map + ooff);
                if (ord >= nfuncs) continue;
                uint64_t foff = 0, favail = 0;
                if (!pe_rva_to_offset_local(map, sz, m.secoff, m.nsecs,
                                            funcs_rva + (uint32_t)ord * 4,
                                            &foff, &favail) || favail < 4) continue;
                uint32_t frva = rex_rd32(map + foff);
                if (!frva || (frva >= drva && frva - drva < dsz)) continue;
                pe_cat_add_func(arr, &n, cap, m.image_base + frva, 0, nm, nl, "export");
            }
        }
    }
    /* Entry point seed. */
    if (m.entry_rva && m.entry_rva < m.image_size)
        pe_cat_add_func(arr, &n, cap, m.image_base + m.entry_rva, 0,
                        NULL, 0, "entry");
    /* PE32+ exception directory. */
    if (m.plus && m.ndirs > 3 && m.dirs[3][0] && m.dirs[3][1]) {
        uint64_t off = 0, avail = 0;
        if (pe_rva_to_offset_local(map, sz, m.secoff, m.nsecs,
                                   m.dirs[3][0], &off, &avail)) {
            uint64_t capb = m.dirs[3][1] < avail ? m.dirs[3][1] : avail;
            uint64_t cnt = capb / 12;
            if (cnt > cap) cnt = cap;
            for (uint64_t i = 0; i < cnt && n < cap; ++i) {
                const uint8_t *rf = map + off + i * 12;
                uint32_t b = rex_rd32(rf), e = rex_rd32(rf + 4);
                if (!b || e <= b || e > m.image_size) continue;
                pe_cat_add_func(arr, &n, cap, m.image_base + b, e - b,
                                NULL, 0, "pdata");
            }
        }
    }
    if (n > 1)
        qsort(arr, n, sizeof *arr, pe_cat_func_cmp);
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "items", &f);
    buf_ch(out, '[');
    uint64_t emitted = 0, more = 0, next = 0;
    int first = 1;
    for (uint64_t i = cursor; i < n; ++i) {
        const uint8_t *nm = arr[i].ext_name ? arr[i].ext_name
                                            : (const uint8_t *)arr[i].name;
        size_t nl = arr[i].ext_name ? arr[i].ext_len : strlen(arr[i].name);
        if (!pe_catalog_name_match(nm, nl, name, name_len))
            continue;
        if (emitted >= limit) { more = 1; next = i; break; }
        if (!first) buf_ch(out, ',');
        first = 0;
        emitted++;
        buf_ch(out, '{');
        int xf = 1;
        buf_dec_field(out, "index", i, &xf);
        buf_str_field(out, "name", nm, nl, &xf);
        buf_hex_field(out, "value", arr[i].va, &xf);
        buf_hex_field(out, "size", arr[i].size, &xf);
        buf_key(out, "table", &xf);
        buf_json_cstr(out, arr[i].table, strlen(arr[i].table));
        buf_dec_field(out, "binding", 1, &xf);
        buf_dec_field(out, "symbol_type", 2, &xf);
        buf_dec_field(out, "section", 0, &xf);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    if (more) { buf_key(out, "next_cursor", &f); buf_hex_str(out, next); }
    buf_key(out, "stop_reason", &f);
    buf_json_cstr(out, more ? "page_limit" : "end", more ? 10 : 3);
    buf_ch(out, '}');
    free(arr);
    fmt_close_map(map, sz);
    return AN_OK;
}
