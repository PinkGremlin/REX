/* Dispatch and generic structured views for PE/Mach-O uniform queries. */

static int fmtq_path_sniff(const uint8_t *path, size_t path_len, int *is_pe,
                           int *is_macho)
{
    if (is_pe) *is_pe = 0;
    if (is_macho) *is_macho = 0;
    if (!path || path_len == 0 || path_len >= 4096 || memchr(path, 0, path_len))
        return 0;
    char name[4096];
    memcpy(name, path, path_len);
    name[path_len] = 0;
    int fd = open(name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return 0;
    uint8_t h[4] = {0};
    ssize_t n = read(fd, h, 4);
    close(fd);
    if (n < 2) return 0;
    if (h[0] == 'M' && h[1] == 'Z') {
        if (is_pe) *is_pe = 1;
        return 1;
    }
    if (n >= 4) {
        int mach = (h[0] == 0xcf && h[1] == 0xfa && h[2] == 0xed && h[3] == 0xfe)
            || (h[0] == 0xfe && h[1] == 0xed && h[2] == 0xfa && h[3] == 0xcf)
            || (h[0] == 0xce && h[1] == 0xfa && h[2] == 0xed && h[3] == 0xfe)
            || (h[0] == 0xfe && h[1] == 0xed && h[2] == 0xfa && h[3] == 0xce)
            || (h[0] == 0xca && h[1] == 0xfe && h[2] == 0xba
                && (h[3] == 0xbe || h[3] == 0xbf))
            || ((h[0] == 0xbe || h[0] == 0xbf) && h[1] == 0xba
                && h[2] == 0xfe && h[3] == 0xca);
        if (mach) {
            if (is_macho) *is_macho = 1;
            return 1;
        }
    }
    return 0;
}

static int fmtq_path_is_pe_macho(const uint8_t *path, size_t path_len)
{
    int pe = 0, mach = 0;
    return fmtq_path_sniff(path, path_len, &pe, &mach) && (pe || mach);
}

static int fmtq_op_handled(const uint8_t *op, size_t op_len)
{
    if (!op) return 0;
    if (op_len == 7 && (!memcmp(op, "summary", 7) || !memcmp(op, "dynamic", 7)))
        return 1;
    if (op_len == 5 && (!memcmp(op, "notes", 5) || !memcmp(op, "dwarf", 5)))
        return 1;
    if (op_len == 6 && (!memcmp(op, "relocs", 6) || !memcmp(op, "inline", 6)))
        return 1;
    if (op_len == 8 && !memcmp(op, "segments", 8)) return 1;
    if (op_len == 4 && (!memcmp(op, "line", 4) || !memcmp(op, "deps", 4)
                        || !memcmp(op, "core", 4)))
        return 1;
    if (op_len == 3 && (!memcmp(op, "btf", 3) || !memcmp(op, "ctf", 3)))
        return 1;
    if (op_len == 2 && !memcmp(op, "go", 2)) return 1;
    if (op_len == 7 && !memcmp(op, "resolve", 7)) return 1;
    if (op_len == 9 && !memcmp(op, "debuginfo", 9)) return 1;
    return 0;
}

static int fmtq_open_any(const uint8_t *path, size_t path_len,
                         const uint8_t **map_out, size_t *sz_out,
                         PeMeta *pm, FmtMach *mf, int *kind_out)
{
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    if (pe_parse_meta(map, sz, pm)) {
        *map_out = map;
        *sz_out = sz;
        *kind_out = 1;
        return AN_OK;
    }
    if (fmt_mach_parse(map, sz, mf)) {
        *map_out = map;
        *sz_out = sz;
        *kind_out = 2;
        return AN_OK;
    }
    fmt_close_map(map, sz);
    return AN_ERR_FORMAT;
}

static int fmtq_pe_find_section(const PeMeta *m, const char *name,
                                FmtSection *out)
{
    size_t want = strlen(name);
    for (uint16_t i = 0; i < m->nsecs && i < 512; ++i) {
        const uint8_t *sh = m->map + m->secoff + (uint64_t)i * 40;
        size_t nl = 0;
        while (nl < 8 && sh[nl]) nl++;
        if (nl != want || memcmp(sh, name, nl) != 0)
            continue;
        uint32_t vsize = rex_rd32(sh + 8);
        uint32_t rva = rex_rd32(sh + 12);
        uint32_t rawsz = rex_rd32(sh + 16);
        uint32_t rawoff = rex_rd32(sh + 20);
        memset(out, 0, sizeof *out);
        out->addr = m->image_base + rva;
        out->size = vsize;
        if (rawsz && rawoff <= m->sz && rawsz <= m->sz - rawoff) {
            out->data = m->map + rawoff;
            out->size = rawsz;
        }
        return 1;
    }
    return 0;
}

static int fmtq_pe_find_section_prefix(const PeMeta *m, const char *prefix,
                                      FmtSection *out)
{
    size_t want = strlen(prefix);
    for (uint16_t i = 0; i < m->nsecs && i < 512; ++i) {
        const uint8_t *sh = m->map + m->secoff + (uint64_t)i * 40;
        size_t nl = 0;
        while (nl < 8 && sh[nl]) nl++;
        if (nl < want || memcmp(sh, prefix, want) != 0)
            continue;
        uint32_t vsize = rex_rd32(sh + 8);
        uint32_t rva = rex_rd32(sh + 12);
        uint32_t rawsz = rex_rd32(sh + 16);
        uint32_t rawoff = rex_rd32(sh + 20);
        memset(out, 0, sizeof *out);
        out->addr = m->image_base + rva;
        out->size = vsize;
        if (rawsz && rawoff <= m->sz && rawsz <= m->sz - rawoff) {
            out->data = m->map + rawoff;
            out->size = rawsz;
        }
        return 1;
    }
    return 0;
}

static int fmtq_mach_find_section(const FmtMach *mf, const char *name,
                                  FmtSection *out)
{
    size_t want = strlen(name);
    for (size_t i = 0; i < mf->nsecs; ++i) {
        const FmtMachSec *s = &mf->secs[i];
        size_t nl = strlen(s->sect);
        if (nl != want || memcmp(s->sect, name, nl) != 0)
            continue;
        memset(out, 0, sizeof *out);
        out->addr = s->addr;
        out->size = s->size;
        unsigned stype = s->flags & 0xffu;
        int zerofill = stype == 1 || stype == 0x0c || stype == 0x12;
        if (!zerofill && s->offset <= mf->len && s->size <= mf->len - s->offset) {
            out->data = mf->base + s->offset;
            out->size = (size_t)s->size;
        }
        return 1;
    }
    return 0;
}

static int fmtq_pe_has_dwarf(const PeMeta *m, int *count_out)
{
    int n = 0;
    for (uint16_t i = 0; i < m->nsecs && i < 512; ++i) {
        const uint8_t *sh = m->map + m->secoff + (uint64_t)i * 40;
        size_t nl = 0;
        while (nl < 8 && sh[nl]) nl++;
        if ((nl >= 6 && memcmp(sh, ".debug", 6) == 0)
            || (nl >= 7 && memcmp(sh, ".zdebug", 7) == 0))
            n++;
    }
    *count_out = n;
    return n > 0;
}

static int fmtq_emit_dwarf_any(Buf *out, const uint8_t *path, size_t path_len)
{
    const uint8_t *map = NULL;
    size_t sz = 0;
    PeMeta pm;
    FmtMach mf;
    int kind = 0;
    int rc = fmtq_open_any(path, path_len, &map, &sz, &pm, &mf, &kind);
    if (rc != AN_OK) return rc;
    int dbg_count = 0;
    const char *fmt_name = NULL;
    if (kind == 1) {
        fmtq_pe_has_dwarf(&pm, &dbg_count);
        fmt_name = pm.plus ? "PE32+" : "PE32";
    } else {
        fmt_mach_has_debug_sections(&mf, &dbg_count);
        fmt_name = mf.fat ? "Mach-O Fat" : "Mach-O";
    }
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, fmt_name, strlen(fmt_name));
    buf_bool_field(out, "present", 0, &f);
    buf_bool_field(out, "available", 0, &f);
    buf_bool_field(out, "debug_sections_present", dbg_count > 0, &f);
    buf_dec_field(out, "debug_section_count", dbg_count, &f);
    buf_key(out, "items", &f);
    buf_lit(out, "[]");
    buf_key(out, "types", &f);
    buf_lit(out, "[]");
    buf_dec_field(out, "units_total", 0, &f);
    buf_key(out, "stop_reason", &f);
    buf_json_cstr(out, "end", strlen("end"));
    buf_key(out, "reason", &f);
    if (dbg_count > 0)
        buf_json_cstr(out, kind == 1 ? "pe_dwarf_not_parsed"
                                     : "macho_dwarf_not_parsed",
                      kind == 1 ? 20 : 23);
    else
        buf_json_cstr(out, "no_dwarf_sections", strlen("no_dwarf_sections"));
    buf_ch(out, '}');
    fmt_close_map(map, sz);
    return AN_OK;
}

static int fmtq_emit_go_any(Buf *out, const uint8_t *path, size_t path_len,
                            uint64_t cursor, uint64_t limit,
                            const uint8_t *filter, size_t flen)
{
    const uint8_t *map = NULL;
    size_t sz = 0;
    PeMeta pm;
    FmtMach mf;
    int kind = 0;
    int rc = fmtq_open_any(path, path_len, &map, &sz, &pm, &mf, &kind);
    if (rc != AN_OK) return rc;
    FmtSection sec;
    int have = 0;
    const char *fmt_name = NULL;
    if (kind == 1) {
        fmt_name = pm.plus ? "PE32+" : "PE32";
        have = fmtq_pe_find_section(&pm, ".gopclntab", &sec);
        if (!have) have = fmtq_pe_find_section_prefix(&pm, ".gopcln", &sec);
        if (!have) have = fmtq_pe_find_section_prefix(&pm, "__gopcln", &sec);
        if (have) {
            FmtSection ts;
            if (fmtq_pe_find_section(&pm, ".text", &ts)) {
                sec.text = ts.data;
                sec.text_size = ts.size;
                sec.text_addr = ts.addr;
            }
        }
    } else {
        fmt_name = mf.fat ? "Mach-O Fat" : "Mach-O";
        have = fmtq_mach_find_section(&mf, "__gopclntab", &sec);
        if (!have) have = fmtq_mach_find_section(&mf, ".gopclntab", &sec);
        if (have) {
            sec.text_addr = mf.text_sec_addr;
            sec.text_size = mf.text_sec_size;
            const FmtMachSec *ts = fmt_mach_find_section(&mf, "__text");
            if (ts && ts->offset <= mf.len && ts->size <= mf.len - ts->offset) {
                sec.text = mf.base + ts->offset;
                sec.text_size = (size_t)ts->size;
                sec.text_addr = ts->addr;
            }
        }
    }
    rc = fmt_emit_go_section(out, have ? &sec : NULL, cursor, limit,
                             filter, flen, fmt_name);
    fmt_close_map(map, sz);
    return rc;
}

static int fmtq_emit_btf_any(Buf *out, const uint8_t *path, size_t path_len,
                             uint64_t cursor, uint64_t limit,
                             const uint8_t *filter, size_t flen)
{
    const uint8_t *map = NULL;
    size_t sz = 0;
    PeMeta pm;
    FmtMach mf;
    int kind = 0;
    int rc = fmtq_open_any(path, path_len, &map, &sz, &pm, &mf, &kind);
    if (rc != AN_OK) return rc;
    FmtSection sec;
    int have = 0;
    const char *fmt_name = NULL;
    if (kind == 1) {
        fmt_name = pm.plus ? "PE32+" : "PE32";
        have = fmtq_pe_find_section(&pm, ".BTF", &sec);
    } else {
        fmt_name = mf.fat ? "Mach-O Fat" : "Mach-O";
        have = fmtq_mach_find_section(&mf, "__BTF", &sec);
        if (!have) have = fmtq_mach_find_section(&mf, ".BTF", &sec);
    }
    rc = fmt_emit_btf_section(out, have ? &sec : NULL, cursor, limit,
                              filter, flen, fmt_name);
    fmt_close_map(map, sz);
    return rc;
}

static int fmtq_emit_ctf_any(Buf *out, const uint8_t *path, size_t path_len)
{
    const uint8_t *map = NULL;
    size_t sz = 0;
    PeMeta pm;
    FmtMach mf;
    int kind = 0;
    int rc = fmtq_open_any(path, path_len, &map, &sz, &pm, &mf, &kind);
    if (rc != AN_OK) return rc;
    FmtSection sec;
    int have = 0;
    const char *fmt_name = NULL;
    if (kind == 1) {
        fmt_name = pm.plus ? "PE32+" : "PE32";
        have = fmtq_pe_find_section(&pm, ".ctf", &sec);
        if (!have) have = fmtq_pe_find_section(&pm, ".SUNW_ctf", &sec);
    } else {
        fmt_name = mf.fat ? "Mach-O Fat" : "Mach-O";
        have = fmtq_mach_find_section(&mf, "__ctf", &sec);
        if (!have) have = fmtq_mach_find_section(&mf, ".ctf", &sec);
    }
    rc = fmt_emit_ctf_section(out, have ? &sec : NULL, fmt_name);
    fmt_close_map(map, sz);
    return rc;
}

static int fmtq_emit_core_any(Buf *out, const uint8_t *path, size_t path_len)
{
    const uint8_t *map = NULL;
    size_t sz = 0;
    PeMeta pm;
    FmtMach mf;
    int kind = 0;
    int rc = fmtq_open_any(path, path_len, &map, &sz, &pm, &mf, &kind);
    if (rc != AN_OK) return rc;
    const char *fmt_name = kind == 1 ? (pm.plus ? "PE32+" : "PE32")
                           : (mf.fat ? "Mach-O Fat" : "Mach-O");
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, fmt_name, strlen(fmt_name));
    buf_bool_field(out, "present", 0, &f);
    buf_bool_field(out, "available", 0, &f);
    buf_key(out, "threads", &f);
    buf_lit(out, "[]");
    buf_dec_field(out, "thread_count", 0, &f);
    buf_key(out, "mappings", &f);
    buf_lit(out, "[]");
    buf_key(out, "auxv", &f);
    buf_lit(out, "[]");
    buf_key(out, "reason", &f);
    buf_json_cstr(out, "not_core_image", strlen("not_core_image"));
    buf_ch(out, '}');
    fmt_close_map(map, sz);
    return AN_OK;
}

static int emit_fmt_query(Buf *out, const uint8_t *op, size_t op_len,
                          const uint8_t *path, size_t path_len,
                          uint64_t a, uint64_t b, uint64_t c,
                          const uint8_t *name, size_t name_len)
{
    int is_pe = 0, is_macho = 0;
    if (!fmtq_path_sniff(path, path_len, &is_pe, &is_macho))
        return AN_ERR_QUERY;
    if (is_pe) {
        if (op_len == 7 && !memcmp(op, "summary", 7))
            return emit_fmt_pe_summary(out, path, path_len);
        if (op_len == 8 && !memcmp(op, "segments", 8))
            return emit_fmt_pe_segments(out, path, path_len);
        if (op_len == 6 && !memcmp(op, "relocs", 6))
            return emit_fmt_pe_relocs(out, path, path_len, a, b);
        if (op_len == 7 && !memcmp(op, "dynamic", 7))
            return emit_fmt_pe_dynamic(out, path, path_len);
        if (op_len == 5 && !memcmp(op, "notes", 5))
            return emit_fmt_pe_notes(out, path, path_len);
        if (op_len == 4 && !memcmp(op, "line", 4))
            return emit_fmt_pe_line(out, path, path_len, a);
        if (op_len == 6 && !memcmp(op, "inline", 6))
            return emit_fmt_pe_inline(out, path, path_len, a);
        if (op_len == 9 && !memcmp(op, "debuginfo", 9))
            return emit_fmt_pe_debuginfo(out, path, path_len);
        if (op_len == 7 && !memcmp(op, "resolve", 7))
            return emit_fmt_pe_resolve(out, path, path_len, a, b, name, name_len);
        if (op_len == 4 && !memcmp(op, "deps", 4))
            return emit_fmt_pe_deps(out, path, path_len, a);
        if (op_len == 5 && !memcmp(op, "dwarf", 5))
            return fmtq_emit_dwarf_any(out, path, path_len);
        if (op_len == 2 && !memcmp(op, "go", 2))
            return fmtq_emit_go_any(out, path, path_len, a, b, name, name_len);
        if (op_len == 3 && !memcmp(op, "btf", 3))
            return fmtq_emit_btf_any(out, path, path_len, a, b, name, name_len);
        if (op_len == 3 && !memcmp(op, "ctf", 3))
            return fmtq_emit_ctf_any(out, path, path_len);
        if (op_len == 4 && !memcmp(op, "core", 4))
            return fmtq_emit_core_any(out, path, path_len);
        return AN_ERR_QUERY;
    }
    if (!is_macho)
        return AN_ERR_QUERY;
    if (op_len == 7 && !memcmp(op, "summary", 7))
        return emit_fmt_macho_summary(out, path, path_len);
    if (op_len == 8 && !memcmp(op, "segments", 8))
        return emit_fmt_macho_segments(out, path, path_len);
    if (op_len == 6 && !memcmp(op, "relocs", 6))
        return emit_fmt_macho_relocs(out, path, path_len, a, b);
    if (op_len == 7 && !memcmp(op, "dynamic", 7))
        return emit_fmt_macho_dynamic(out, path, path_len);
    if (op_len == 5 && !memcmp(op, "notes", 5))
        return emit_fmt_macho_notes(out, path, path_len);
    if (op_len == 4 && !memcmp(op, "line", 4))
        return emit_fmt_macho_line(out, path, path_len, a);
    if (op_len == 6 && !memcmp(op, "inline", 6))
        return emit_fmt_macho_inline(out, path, path_len, a);
    if (op_len == 9 && !memcmp(op, "debuginfo", 9))
        return emit_fmt_macho_debuginfo(out, path, path_len);
    if (op_len == 7 && !memcmp(op, "resolve", 7))
        return emit_fmt_macho_resolve(out, path, path_len, a, b, name, name_len);
    if (op_len == 4 && !memcmp(op, "deps", 4))
        return emit_fmt_macho_deps(out, path, path_len, a);
    if (op_len == 5 && !memcmp(op, "dwarf", 5))
        return fmtq_emit_dwarf_any(out, path, path_len);
    if (op_len == 2 && !memcmp(op, "go", 2))
        return fmtq_emit_go_any(out, path, path_len, a, b, name, name_len);
    if (op_len == 3 && !memcmp(op, "btf", 3))
        return fmtq_emit_btf_any(out, path, path_len, a, b, name, name_len);
    if (op_len == 3 && !memcmp(op, "ctf", 3))
        return fmtq_emit_ctf_any(out, path, path_len);
    if (op_len == 4 && !memcmp(op, "core", 4))
        return fmtq_emit_core_any(out, path, path_len);
    return AN_ERR_QUERY;
}

static int fmtq_emit_funcs_fallback(Buf *out, const uint8_t *path,
                                    size_t path_len, uint64_t cursor,
                                    uint64_t limit, const uint8_t *name,
                                    size_t name_len)
{
    int is_pe = 0, is_macho = 0;
    if (!fmtq_path_sniff(path, path_len, &is_pe, &is_macho))
        return AN_ERR_QUERY;
    if (is_macho)
        return emit_fmt_macho_funcs(out, path, path_len, cursor,
                                    limit ? limit : 64, name, name_len);
    return AN_ERR_QUERY;
}
