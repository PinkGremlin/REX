}

typedef struct {
    const uint8_t *name;
    size_t name_len;
    const uint8_t *dir;
    size_t dir_len;
} DLineFile;

typedef struct {
    const uint8_t *str;
    size_t len;
    uint64_t val;
    int is_str;
} DFormValue;

static int dwarf_read_cstr(const uint8_t **pp, const uint8_t *end,
                           const uint8_t **s, size_t *n)
{
    const uint8_t *p = *pp;
    const uint8_t *nul = memchr(p, 0, (size_t)(end - p));
    if (!nul)
        return 0;
    *s = p;
    *n = (size_t)(nul - p);
    *pp = nul + 1;
    return 1;
}

static int dwarf_read_form(const uint8_t **pp, const uint8_t *end, uint16_t form,
                           unsigned offset_size, const uint8_t *strsec, size_t strsz,
                           const uint8_t *linesec, size_t linesz, DFormValue *out)
{
    memset(out, 0, sizeof *out);
    const uint8_t *p = *pp;
    uint64_t off = 0;
    switch (form) {
    case 0x08: { /* DW_FORM_string */
        const uint8_t *s = NULL; size_t n = 0;
        if (!dwarf_read_cstr(&p, end, &s, &n)) return 0;
        out->is_str = 1; out->str = s; out->len = n;
        break;
    }
    case 0x0e: /* DW_FORM_strp */
    case 0x1f: /* DW_FORM_line_strp */
        if (p + offset_size > end) return 0;
        off = offset_size == 8 ? rex_rd64(p) : rex_rd32(p);
        p += offset_size;
        {
            const uint8_t *base = form == 0x1f ? linesec : strsec;
            size_t sz = form == 0x1f ? linesz : strsz;
            if (!base || off >= sz) return 0;
            const uint8_t *nul = memchr(base + off, 0, sz - (size_t)off);
            size_t n = nul ? (size_t)(nul - (base + off)) : sz - (size_t)off;
            out->is_str = 1;
            out->str = base + off;
            out->len = n;
        }
        break;
    case 0x0b: /* data1 */
    case 0x0c: /* flag */
        if (p + 1 > end) return 0;
        out->val = *p++;
        break;
    case 0x05: /* data2 */
        if (p + 2 > end) return 0;
        out->val = rex_rd16(p); p += 2; break;
    case 0x06: /* data4 */
        if (p + 4 > end) return 0;
        out->val = rex_rd32(p); p += 4; break;
    case 0x07: /* data8 */
        if (p + 8 > end) return 0;
        out->val = rex_rd64(p); p += 8; break;
    case 0x0d: { /* sdata */
        int64_t sv = 0;
        if (!read_sleb(&p, end, &sv)) return 0;
        out->val = (uint64_t)sv;
        break;
    }
    case 0x0f: /* udata */
        if (!read_uleb(&p, end, &out->val)) return 0;
        break;
    case 0x17: /* sec_offset */
        if (p + offset_size > end) return 0;
        out->val = offset_size == 8 ? rex_rd64(p) : rex_rd32(p);
        p += offset_size;
        break;
    case 0x18: { /* exprloc */
        uint64_t n = 0;
        if (!read_uleb(&p, end, &n) || n > (uint64_t)(end - p)) return 0;
        p += n;
        break;
    }
    case 0x19: /* flag_present */
        out->val = 1;
        break;
    case 0x1e: /* data16 */
        if (p + 16 > end) return 0;
        p += 16;
        break;
    case 0x21: /* implicit_const */
        if (!read_uleb(&p, end, &out->val)) return 0;
        break;
    default:
        return 0;
    }
    *pp = p;
    return 1;
}

static int line_row_compare(const void *a, const void *b)
{
    const RexLineRow *ra = a, *rb = b;
    if (ra->addr < rb->addr) return -1;
    if (ra->addr > rb->addr) return 1;
    if (ra->order < rb->order) return -1;
    if (ra->order > rb->order) return 1;
    return 0;
}

static void line_row_push(RexLineRow r)
{
    if (G.nlines >= 2000000)
        return;
    if (G.nlines == G.caplines) {
        size_t nc = G.caplines ? G.caplines * 2 : 256;
        RexLineRow *next = realloc(G.lines, nc * sizeof *next);
        if (!next)
            return;
        G.lines = next;
        G.caplines = nc;
    }
    G.lines[G.nlines++] = r;
}

static void dwarf_parse_line_unit(const uint8_t *unit, const uint8_t *end,
                                  const uint8_t *strsec, size_t strsz,
                                  const uint8_t *linesec, size_t linesz,
                                  uint64_t *order_out)
{
    const uint8_t *p = unit;
    if (p + 4 > end)
        return;
    uint64_t len = rex_rd32(p);
    p += 4;
    unsigned offset_size = 4;
    if (len == 0xffffffffu) {
        if (p + 8 > end) return;
        len = rex_rd64(p);
        p += 8;
        offset_size = 8;
    }
    if (len == 0 || len > (uint64_t)(end - p))
        return;
    const uint8_t *unit_end = p + len;
    if (p + 2 > unit_end)
        return;
    uint16_t version = rex_rd16(p);
    p += 2;
    if (version < 2 || version > 5)
        return;
    uint8_t address_size = 8;
    if (version >= 5) {
        if (p + 2 > unit_end) return;
        address_size = *p++;
        p++; /* segment_selector_size */
    }
    if (p + offset_size > unit_end) return;
    uint64_t header_len = offset_size == 8 ? rex_rd64(p) : rex_rd32(p);
    p += offset_size;
    const uint8_t *header_end = p + header_len;
    if (header_end > unit_end || p + 6 > header_end)
        return;
    uint8_t min_inst = *p++;
    uint8_t max_ops = version >= 4 ? *p++ : 1;
    uint8_t default_is_stmt = *p++;
    int8_t line_base = (int8_t)*p++;
    uint8_t line_range = *p++;
    if (line_range == 0)
        return;
    uint8_t opcode_base = *p++;
    if (opcode_base == 0 || p + (uint64_t)(opcode_base - 1) > header_end)
        return;
    const uint8_t *std_lens = p;
    p += opcode_base - 1;

    DLineFile *dirs = NULL;
    size_t ndirs = 0;
    DLineFile *files = NULL;
    size_t nfiles = 0;
    int files_one_based = version < 5;
    if (version >= 5) {
        if (p >= header_end) goto cleanup;
        uint8_t dir_fmt_n = *p++;
        uint64_t dir_fmt[16][2];
        if (dir_fmt_n > 16) goto cleanup;
        for (unsigned i = 0; i < dir_fmt_n; ++i) {
            if (!read_uleb(&p, header_end, &dir_fmt[i][0])
                || !read_uleb(&p, header_end, &dir_fmt[i][1]))
                goto cleanup;
        }
        uint64_t dir_count = 0;
        if (!read_uleb(&p, header_end, &dir_count) || dir_count > 65536)
            goto cleanup;
        ndirs = (size_t)dir_count;
        dirs = calloc(ndirs ? ndirs : 1, sizeof *dirs);
        if (!dirs) goto cleanup;
        for (uint64_t i = 0; i < dir_count; ++i) {
            for (unsigned k = 0; k < dir_fmt_n; ++k) {
                DFormValue fv;
                if (!dwarf_read_form(&p, header_end, (uint16_t)dir_fmt[k][1],
                                     offset_size, strsec, strsz, linesec, linesz, &fv))
                    goto cleanup;
                if (dir_fmt[k][0] == 1 && fv.is_str) {
                    dirs[i].name = fv.str;
                    dirs[i].name_len = fv.len;
                }
            }
        }
        if (p >= header_end) goto cleanup;
        uint8_t file_fmt_n = *p++;
        uint64_t file_fmt[16][2];
        if (file_fmt_n > 16) goto cleanup;
        for (unsigned i = 0; i < file_fmt_n; ++i) {
            if (!read_uleb(&p, header_end, &file_fmt[i][0])
                || !read_uleb(&p, header_end, &file_fmt[i][1]))
                goto cleanup;
        }
        uint64_t file_count = 0;
        if (!read_uleb(&p, header_end, &file_count) || file_count > 65536)
            goto cleanup;
        nfiles = (size_t)file_count + 1; /* keep index 0 unused for uniform lookup */
        files = calloc(nfiles, sizeof *files);
        if (!files) goto cleanup;
        for (uint64_t i = 0; i < file_count; ++i) {
            const uint8_t *fname = NULL;
            size_t fname_len = 0;
            uint64_t dir_idx = 0;
            for (unsigned k = 0; k < file_fmt_n; ++k) {
                DFormValue fv;
                if (!dwarf_read_form(&p, header_end, (uint16_t)file_fmt[k][1],
                                     offset_size, strsec, strsz, linesec, linesz, &fv))
                    goto cleanup;
                if (file_fmt[k][0] == 1 && fv.is_str) {
                    fname = fv.str;
                    fname_len = fv.len;
                } else if (file_fmt[k][0] == 2) {
                    dir_idx = fv.val;
                }
            }
            /* v5 file indices are 0-based in the table; store at i+1 and
               resolve 0-based indices through the bias below. */
            DLineFile *f = &files[i + 1];
            f->name = fname;
            f->name_len = fname_len;
            if (dir_idx < ndirs) {
                f->dir = dirs[dir_idx].name;
                f->dir_len = dirs[dir_idx].name_len;
            }
        }
        files_one_based = 0;
    } else {
        /* v2-v4: NUL-terminated directory list, then file entries. */
        const uint8_t *s = NULL;
        size_t n = 0;
        p = std_lens + (opcode_base - 1);
        ndirs = 1; /* index 0 unused */
        dirs = calloc(1, sizeof *dirs);
        if (!dirs) goto cleanup;
        while (p < header_end) {
            if (!dwarf_read_cstr(&p, header_end, &s, &n)) goto cleanup;
            if (n == 0)
                break;
            DLineFile *next = realloc(dirs, (ndirs + 1) * sizeof *next);
            if (!next) goto cleanup;
            dirs = next;
            dirs[ndirs].name = s;
            dirs[ndirs].name_len = n;
            dirs[ndirs].dir = NULL;
            dirs[ndirs].dir_len = 0;
            ndirs++;
        }
        nfiles = 1;
        files = calloc(1, sizeof *files);
        if (!files) goto cleanup;
        while (p < header_end) {
            const uint8_t *fn = NULL; size_t fnl = 0;
            if (!dwarf_read_cstr(&p, header_end, &fn, &fnl)) goto cleanup;
            if (fnl == 0)
                break;
            uint64_t di = 0, mt = 0, sz = 0;
            if (!read_uleb(&p, header_end, &di)
                || !read_uleb(&p, header_end, &mt)
                || !read_uleb(&p, header_end, &sz))
                goto cleanup;
            DLineFile *next = realloc(files, (nfiles + 1) * sizeof *next);
            if (!next) goto cleanup;
            files = next;
            DLineFile *f = &files[nfiles];
            memset(f, 0, sizeof *f);
            f->name = fn;
            f->name_len = fnl;
            if (di < ndirs) {
                f->dir = dirs[di].name;
                f->dir_len = dirs[di].name_len;
            }
            nfiles++;
        }
        files_one_based = 1;
    }
    if (p > header_end)
        goto cleanup;
    {
        const uint8_t *prog = header_end;
        if (prog >= unit_end)
            goto cleanup;
        uint64_t address = 0;
        uint64_t op_index = 0;
        uint64_t file = 1;
        int64_t line = 1;
        uint64_t column = 0;
        int is_stmt = default_is_stmt;
        int end_sequence = 0;
        const uint8_t *q = prog;
        while (q < unit_end) {
            uint8_t op = *q++;
            if (op == 0) {
                uint64_t ext_len = 0;
                if (!read_uleb(&q, unit_end, &ext_len) || ext_len == 0
                    || ext_len > (uint64_t)(unit_end - q))
                    break;
                const uint8_t *ext_end = q + ext_len;
                uint8_t sub = *q++;
                if (sub == 1) { /* DW_LNE_end_sequence */
                    RexLineRow r;
                    memset(&r, 0, sizeof r);
                    r.addr = address;
                    r.order = (*order_out)++;
                    r.line = line > 0 ? (uint32_t)line : 0;
                    r.column = (uint16_t)(column > 65535 ? 65535 : column);
                    r.is_stmt = (uint8_t)is_stmt;
                    r.end_sequence = 1;
                    line_row_push(r);
                    address = 0;
                    op_index = 0;
                    file = 1;
                    line = 1;
                    column = 0;
                    is_stmt = default_is_stmt;
                    end_sequence = 0;
                } else if (sub == 2) { /* DW_LNE_set_address */
                    if ((size_t)(ext_end - q) >= address_size) {
                        uint64_t v = 0;
                        for (unsigned b = 0; b < address_size && b < 8; ++b)
                            v |= (uint64_t)q[b] << (b * 8);
                        address = v;
                        op_index = 0;
                    }
                } else if (sub == 3 && version < 5) {
                    const uint8_t *ep = q;
                    const uint8_t *fs = NULL; size_t fl = 0;
                    uint64_t di = 0, mt = 0, sz = 0;
                    if (dwarf_read_cstr(&ep, ext_end, &fs, &fl)
                        && read_uleb(&ep, ext_end, &di)
                        && read_uleb(&ep, ext_end, &mt)
                        && read_uleb(&ep, ext_end, &sz)) {
                        DLineFile *next = realloc(files, (nfiles + 1) * sizeof *next);
                        if (next) {
                            files = next;
                            DLineFile *f = &files[nfiles];
                            memset(f, 0, sizeof *f);
                            f->name = fs; f->name_len = fl;
                            if (di < ndirs) { f->dir = dirs[di].name; f->dir_len = dirs[di].name_len; }
                            nfiles++;
                        }
                    }
                } else if (sub == 4 && version >= 4) {
                    const uint8_t *ep = q;
                    uint64_t disc = 0;
                    (void)read_uleb(&ep, ext_end, &disc);
                }
                q = ext_end;
                continue;
            }
            if (op < opcode_base) {
                switch (op) {
                case 1: { /* DW_LNS_copy */
                    RexLineRow r;
                    memset(&r, 0, sizeof r);
                    r.addr = address;
                    r.order = (*order_out)++;
                    const DLineFile *f = NULL;
                    if (files_one_based) {
                        if (file < nfiles) f = &files[file];
                    } else {
                        if (file < nfiles) f = &files[file];
                    }
                    if (f) { r.file = f->name; r.file_len = f->name_len; r.dir = f->dir; r.dir_len = f->dir_len; }
                    r.line = line > 0 ? (uint32_t)line : 0;
                    r.column = (uint16_t)(column > 65535 ? 65535 : column);
                    r.is_stmt = (uint8_t)is_stmt;
                    r.end_sequence = 0;
                    line_row_push(r);
                    end_sequence = 0;
                    break;
                }
                case 2: { /* advance_pc */
                    uint64_t adv = 0;
                    if (!read_uleb(&q, unit_end, &adv)) { q = unit_end; break; }
                    uint64_t total = op_index + adv;
                    address += (uint64_t)min_inst * (max_ops ? total / max_ops : total);
                    op_index = max_ops ? total % max_ops : 0;
                    break;
                }
                case 3: { /* advance_line */
                    int64_t adv = 0;
                    if (!read_sleb(&q, unit_end, &adv)) { q = unit_end; break; }
                    line += adv;
                    break;
                }
                case 4: { /* set_file */
                    uint64_t v = 0;
                    if (!read_uleb(&q, unit_end, &v)) { q = unit_end; break; }
                    file = v + (files_one_based ? 0 : 1);
                    break;
                }
                case 5: { /* set_column */
                    uint64_t v = 0;
                    if (!read_uleb(&q, unit_end, &v)) { q = unit_end; break; }
                    column = v;
                    break;
                }
                case 6: is_stmt = !is_stmt; break;
                case 7: break; /* set_basic_block */
                case 8: { /* const_add_pc */
                    uint64_t adv = (uint64_t)((255 - opcode_base) / line_range);
                    uint64_t total = op_index + adv;
                    address += (uint64_t)min_inst * (max_ops ? total / max_ops : total);
                    op_index = max_ops ? total % max_ops : 0;
                    break;
                }
                case 9: { /* fixed_advance_pc */
                    if (q + 2 > unit_end) { q = unit_end; break; }
                    uint16_t adv = rex_rd16(q);
                    q += 2;
                    address += adv * min_inst;
                    op_index = 0;
                    break;
                }
                case 10: break; /* set_prologue_end */
                case 12: { /* set_isa */
                    uint64_t v = 0;
                    if (!read_uleb(&q, unit_end, &v)) q = unit_end;
                    break;
                }
                default: {
                    unsigned argn = op - 1 < opcode_base - 1 ? std_lens[op - 1] : 0;
                    for (unsigned a = 0; a < argn; ++a) {
                        uint64_t v = 0;
                        if (!read_uleb(&q, unit_end, &v)) { q = unit_end; break; }
                    }
                    break;
                }
                }
                continue;
            }
            /* Special opcode. */
            unsigned adjusted = (unsigned)op - opcode_base;
            unsigned op_advance = adjusted / line_range;
            int line_advance = (int)line_base + (int)(adjusted % line_range);
            uint64_t total = op_index + op_advance;
            address += (uint64_t)min_inst * (max_ops ? total / max_ops : total);
            op_index = max_ops ? total % max_ops : 0;
            line += line_advance;
            RexLineRow r;
            memset(&r, 0, sizeof r);
            r.addr = address;
            r.order = (*order_out)++;
            const DLineFile *f = file < nfiles ? &files[file] : NULL;
            if (f) { r.file = f->name; r.file_len = f->name_len; r.dir = f->dir; r.dir_len = f->dir_len; }
            r.line = line > 0 ? (uint32_t)line : 0;
            r.column = (uint16_t)(column > 65535 ? 65535 : column);
            r.is_stmt = (uint8_t)is_stmt;
            r.end_sequence = 0;
            line_row_push(r);
            end_sequence = 0;
        }
        (void)end_sequence;
    }
cleanup:
    free(dirs);
    free(files);
}

static void ensure_lines_loaded(void)
{
    if (G.lines_loaded)
        return;
    G.lines_loaded = 1;
    G.lines_valid = 0;
    DbgBlob ls = {0}, ss = {0}, lss = {0};
    if (!dbg_section(".debug_line", &ls) || ls.size == 0)
        return;
    const uint8_t *strsec = NULL, *linesec = NULL;
    size_t strsz = 0, linesz = 0;
    if (dbg_section(".debug_str", &ss)) {
        strsec = ss.data;
        strsz = ss.size;
    }
    if (dbg_section(".debug_line_str", &lss)) {
        linesec = lss.data;
        linesz = lss.size;
    }
    const uint8_t *base = ls.data;
    const uint8_t *end = base + ls.size;
    const uint8_t *p = base;
    uint64_t order = 0;
    while (p + 4 <= end) {
        if (p + 4 > end) break;
        uint32_t l32 = rex_rd32(p);
        uint64_t len = l32;
        uint64_t hdr = 4;
        if (l32 == 0xffffffffu) {
            if (p + 12 > end) break;
            len = rex_rd64(p + 4);
            hdr = 12;
        }
        if (len == 0) break;
        if (len > (uint64_t)(end - p) - hdr) break;
        const uint8_t *unit = p;
        const uint8_t *unit_end = p + hdr + len;
        dwarf_parse_line_unit(unit, unit_end, strsec, strsz, linesec, linesz, &order);
        p = unit_end;
    }
    if (G.nlines) {
        qsort(G.lines, G.nlines, sizeof *G.lines, line_row_compare);
        G.lines_valid = 1;
    }
}

static int emit_line_query(Buf *out, uint64_t va)
{
    ensure_lines_loaded();
    buf_ch(out, '{');
    int first = 1;
    buf_dec_field(out, "schema_version", 1, &first);
    buf_hex_field(out, "va", va, &first);
    if (!G.lines_valid) {
        buf_bool_field(out, "found", 0, &first);
        buf_key(out, "reason", &first);
        buf_json_cstr(out, "no_debug_line", 13);
        buf_ch(out, '}');
        return AN_OK;
    }
    size_t lo = 0, hi = G.nlines;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (G.lines[mid].addr <= va) lo = mid + 1; else hi = mid;
    }
    if (lo == 0 || G.lines[lo - 1].end_sequence) {
        buf_bool_field(out, "found", 0, &first);
        buf_key(out, "reason", &first);
        buf_json_cstr(out, "not_covered", 11);
        buf_ch(out, '}');
        return AN_OK;
    }
    const RexLineRow *r = &G.lines[lo - 1];
    buf_bool_field(out, "found", 1, &first);
    if (r->dir && r->dir_len)
        buf_str_field(out, "directory", r->dir, r->dir_len, &first);
    if (r->file)
        buf_str_field(out, "file", r->file, r->file_len, &first);
    buf_dec_field(out, "line", r->line, &first);
    buf_dec_field(out, "column", r->column, &first);
    buf_bool_field(out, "is_stmt", r->is_stmt, &first);
    buf_ch(out, '}');
    return AN_OK;
}

