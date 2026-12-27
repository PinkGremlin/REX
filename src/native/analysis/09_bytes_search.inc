static const char *seg_type_name(uint32_t type)
{
    switch (type) {
    case 0: return "PT_NULL";
    case 1: return "PT_LOAD";
    case 2: return "PT_DYNAMIC";
    case 3: return "PT_INTERP";
    case 4: return "PT_NOTE";
    case 5: return "PT_SHLIB";
    case 6: return "PT_PHDR";
    case 7: return "PT_TLS";
    case 0x6474e550u: return "PT_GNU_EH_FRAME";
    case 0x6474e551u: return "PT_GNU_STACK";
    case 0x6474e552u: return "PT_GNU_RELRO";
    case 0x6474e553u: return "PT_GNU_PROPERTY";
    case 0x70000000u: return "PT_LOPROC";
    case 0x7fffffffu: return "PT_HIPROC";
    default: return NULL;
    }
}

static void emit_segments_query(Buf *out)
{
    load_phdrs();
    buf_ch(out, '{');
    int first = 1;
    buf_dec_field(out, "schema_version", 1, &first);
    buf_bool_field(out, "valid", G.ph_valid, &first);
    buf_key(out, "items", &first);
    buf_ch(out, '[');
    for (uint32_t i = 0; G.ph_valid && i < G.phnum; ++i) {
        const RexPhdr *p = &G.phdrs[i];
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int ff = 1;
        buf_dec_field(out, "index", i, &ff);
        buf_dec_field(out, "type", p->type, &ff);
        const char *tn = seg_type_name(p->type);
        if (tn) {
            buf_key(out, "type_name", &ff);
            buf_json_cstr(out, tn, strlen(tn));
        }
        buf_hex_field(out, "flags", p->flags, &ff);
        buf_bool_field(out, "read", (p->flags & 4) != 0, &ff);
        buf_bool_field(out, "write", (p->flags & 2) != 0, &ff);
        buf_bool_field(out, "exec", (p->flags & 1) != 0, &ff);
        buf_hex_field(out, "offset", p->off, &ff);
        buf_hex_field(out, "vaddr", p->vaddr, &ff);
        buf_hex_field(out, "paddr", p->paddr, &ff);
        buf_hex_field(out, "filesz", p->filesz, &ff);
        buf_hex_field(out, "memsz", p->memsz, &ff);
        buf_hex_field(out, "align", p->align, &ff);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_ch(out, '}');
}

static int lookup_va_kind(uint64_t va, uint64_t *off_out, uint64_t *span_out)
{
    load_phdrs();
    int file_found = 0, zero_found = 0;
    uint64_t off = 0, span = 0;
    if (G.ph_valid) {
        for (uint32_t i = 0; i < G.phnum; ++i) {
            const RexPhdr *p = &G.phdrs[i];
            if (p->type != 1 || (p->filesz > p->memsz))
                continue;
            if (p->memsz > UINT64_MAX - p->vaddr)
                continue;
            if (p->filesz && (p->off > G.size || p->filesz > G.size - p->off))
                continue;
            if (va < p->vaddr || va - p->vaddr >= p->memsz)
                continue;
            uint64_t rel = va - p->vaddr;
            if (rel < p->filesz) {
                uint64_t o = p->off + rel;
                uint64_t avail = p->filesz - rel;
                if (file_found && off != o)
                    return AN_ERR_AMBIGUOUS;
                file_found = 1;
                off = o;
                if (!span || avail < span)
                    span = avail;
            } else {
                zero_found = 1;
            }
        }
    }
    if (file_found) {
        if (off_out) *off_out = off;
        if (span_out) *span_out = span;
        return AN_OK;
    }
    if (zero_found)
        return AN_ERR_ZERO_FILL;
    load_sections();
    if (G.sec_valid && G.secs) {
        for (size_t i = 0; i < G.shnum; ++i) {
            const RexSec *s = &G.secs[i];
            if (!(s->flags & 2) || s->type == 0)
                continue;
            if (va < s->addr)
                continue;
            uint64_t rel = va - s->addr;
            if (rel >= s->size) {
                if (G.image_format == IMAGE_FMT_PE && rel - s->size < s->info)
                    zero_found = 1;
                continue;
            }
            if (s->type == 8) {
                if (G.image_format == IMAGE_FMT_PE || G.image_format == IMAGE_FMT_MACHO)
                    zero_found = 1;
                continue;
            }
            if (s->off > G.size || s->size > G.size - s->off)
                continue;
            uint64_t mapped = s->off + rel;
            if (file_found && off != mapped)
                return AN_ERR_AMBIGUOUS;
            file_found = 1;
            off = mapped;
            uint64_t available = s->size - rel;
            if (!span || available < span)
                span = available;
        }
    }
    if (file_found) {
        if (off_out) *off_out = off;
        if (span_out) *span_out = span;
        return AN_OK;
    }
    if (zero_found)
        return AN_ERR_ZERO_FILL;
    return AN_ERR_UNMAPPED;
}

static void emit_image_mapping(Buf *out, uint64_t address, int by_offset)
{
    uint64_t mapped = 0, span = 0;
    int rc = AN_ERR_UNMAPPED;
    if (!by_offset) {
        rc = lookup_va_kind(address, &mapped, &span);
    } else {
        load_sections();
        for (size_t i = 0; G.secs && i < G.shnum; ++i) {
            const RexSec *s = &G.secs[i];
            if (s->type != 1 || address < s->off || address - s->off >= s->size)
                continue;
            uint64_t rel = address - s->off;
            uint64_t va = s->addr + rel;
            if (rc == AN_OK && mapped != va) {
                rc = AN_ERR_AMBIGUOUS;
                break;
            }
            uint64_t available = s->size - rel;
            if (rc != AN_OK || available < span)
                span = available;
            mapped = va;
            rc = AN_OK;
        }
    }
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_hex_field(out, by_offset ? "file_offset" : "va", address, &f);
    const char *kind = rc == AN_OK ? "file_backed" : rc == AN_ERR_ZERO_FILL ? "zero_fill"
                     : rc == AN_ERR_AMBIGUOUS ? "ambiguous" : "unmapped";
    buf_key(out, "kind", &f);
    buf_json_cstr(out, kind, strlen(kind));
    if (rc == AN_OK) {
        buf_hex_field(out, by_offset ? "va" : "file_offset", mapped, &f);
        buf_hex_field(out, "span_bytes", span, &f);
    }
    buf_ch(out, '}');
}

static int emit_image_disassembly(Buf *out, uint64_t va, uint64_t count)
{
    if (!count || count > 128)
        return AN_ERR_ARGS;
    uint64_t off = 0, span = 0;
    int rc = lookup_va_kind(va, &off, &span);
    if (rc != AN_OK)
        return rc;
    if (!scan_ensure_handle())
        return AN_ERR_OOM;
    const uint8_t *p = G.map + off;
    size_t left = (size_t)(span < count * 15 ? span : count * 15);
    uint64_t next = va, rows = 0;
    buf_lit(out, "{\"schema_version\":1,\"va\":\"");
    buf_hex(out, va);
    buf_lit(out, "\",\"instructions\":[");
    while (rows < count && left) {
        uint64_t start = next;
        const uint8_t *bytes = p;
        if (!cs_disasm_iter(G.scan_handle, &p, &left, &next, G.scan_insn)) {
            if (cs_errno(G.scan_handle) != CS_ERR_OK) {
                scan_reset_handle();
                return AN_ERR_FORMAT;
            }
            break;
        }
        if (rows++) buf_ch(out, ',');
        buf_ch(out, '{');
        int f = 1;
        buf_hex_field(out, "va", start, &f);
        buf_hex_field(out, "file_offset", off + (start - va), &f);
        buf_key(out, "bytes", &f);
        buf_ch(out, '"');
        for (uint16_t i = 0; i < G.scan_insn->size; ++i) {
            static const char hex[] = "0123456789abcdef";
            buf_ch(out, hex[bytes[i] >> 4]);
            buf_ch(out, hex[bytes[i] & 15]);
        }
        buf_ch(out, '"');
        buf_key(out, "mnemonic", &f);
        buf_json_cstr(out, G.scan_insn->mnemonic, strlen(G.scan_insn->mnemonic));
        buf_key(out, "operands", &f);
        buf_json_cstr(out, G.scan_insn->op_str, strlen(G.scan_insn->op_str));
        char ann[1024];
        if (note_lookup_va(start, 0, ann, sizeof ann) && ann[0]) {
            buf_lit(out, ",\"annotation_name\":");
            buf_json_cstr(out, ann, strlen(ann));
        }
        if (note_lookup_va(start, 1, ann, sizeof ann) && ann[0]) {
            buf_lit(out, ",\"annotation_comment\":");
            buf_json_cstr(out, ann, strlen(ann));
        }
        buf_ch(out, '}');
    }
    buf_lit(out, "],\"next_va\":\"");
    buf_hex(out, next);
    buf_lit(out, "\",\"stop_reason\":");
    const char *stop = rows == count ? "count_limit"
                     : left ? "undecodable_or_truncated" : "file_backed_limit";
    buf_json_cstr(out, stop, strlen(stop));
    buf_ch(out, '}');
    return AN_OK;
}

static int emit_bytes_query(Buf *out, uint64_t addr, uint64_t length, uint64_t mode)
{
    if (length == 0)
        length = 64;
    if (length > 4096)
        return AN_ERR_ARGS;
    uint64_t off = 0, span = 0;
    const char *kind = mode == 1 ? "file_offset" : "va";
    if (mode == 1) {
        if (addr > G.size)
            return AN_ERR_CURSOR;
        off = addr;
        span = G.size - addr;
    } else {
        int lr = lookup_va_kind(addr, &off, &span);
        if (lr != AN_OK)
            return lr;
    }
    uint64_t n = length < span ? length : span;
    buf_ch(out, '{');
    int first = 1;
    buf_dec_field(out, "schema_version", 1, &first);
    buf_key(out, "address_kind", &first);
    buf_json_cstr(out, kind, strlen(kind));
    buf_hex_field(out, "address", addr, &first);
    buf_hex_field(out, "file_offset", off, &first);
    buf_dec_field(out, "length", n, &first);
    buf_bool_field(out, "truncated", n < length, &first);
    buf_key(out, "hex", &first);
    buf_ch(out, '"');
    static const char hx[] = "0123456789abcdef";
    buf_reserve(out, (size_t)n * 2 + 2);
    if (!out->failed) {
        for (uint64_t i = 0; i < n; ++i) {
            uint8_t b = G.map[off + i];
            out->data[out->len++] = (uint8_t)hx[b >> 4];
            out->data[out->len++] = (uint8_t)hx[b & 15];
        }
    }
    buf_ch(out, '"');
    buf_key(out, "ascii", &first);
    buf_ch(out, '"');
    buf_reserve(out, (size_t)n * 2 + 2);
    if (!out->failed) {
        for (uint64_t i = 0; i < n; ++i) {
            uint8_t b = G.map[off + i];
            uint8_t c = (b >= 32 && b <= 126) ? b : '.';
            if (c == '"' || c == '\\')
                out->data[out->len++] = '\\';
            out->data[out->len++] = c;
        }
    }
    buf_ch(out, '"');
    buf_ch(out, '}');
    return AN_OK;
}

static int emit_plt_query(Buf *out, uint64_t cursor, uint64_t limit)
{
    if (limit == 0 || limit > AN_MAX_PAGE)
        return AN_ERR_ARGS;
    load_plts();
    size_t lo = 0, hi = G.nplts;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (G.plts[mid].stub < cursor) lo = mid + 1; else hi = mid;
    }
    buf_lit(out, "{\"schema_version\":1,\"items\":[");
    size_t i = lo;
    uint64_t rows = 0;
    while (i < G.nplts && rows < limit) {
        const RexPlt *p = &G.plts[i++];
        if (rows) buf_ch(out, ',');
        buf_ch(out, '{');
        int f = 1;
        buf_hex_field(out, "stub", p->stub, &f);
        buf_hex_field(out, "end", p->end, &f);
        buf_hex_field(out, "got", p->got, &f);
        buf_key(out, "name", &f);
        buf_json_str(out, p->name, p->name_len);
        buf_ch(out, '}');
        rows++;
    }
    int more = i < G.nplts;
    buf_lit(out, "],\"stop_reason\":");
    buf_ch(out, '"');
    buf_lit(out, more ? "page_limit" : "end");
    buf_ch(out, '"');
    if (more) {
        buf_lit(out, ",\"next_cursor\":\"");
        buf_hex(out, G.plts[i].stub);
        buf_ch(out, '"');
    }
    buf_ch(out, '}');
    return AN_OK;
}

static int parse_hex_pattern(const uint8_t *s, size_t n, uint8_t *dst, size_t cap, size_t *out_len)
{
    if (n < 2 || (n & 1) || n / 2 > cap)
        return 0;
    for (size_t i = 0; i < n; i += 2) {
        int hi = -1, lo = -1;
        for (int k = 0; k < 2; ++k) {
            uint8_t c = s[i + (size_t)k];
            int v;
            if (c >= '0' && c <= '9') v = c - '0';
            else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
            else return 0;
            if (k == 0) hi = v; else lo = v;
        }
        dst[i / 2] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = n / 2;
    return 1;
}

static int emit_wstrings_query(Buf *out, uint64_t cursor, uint64_t limit)
{
    if (limit == 0 || limit > AN_MAX_PAGE)
        return AN_ERR_ARGS;
    if (cursor >= G.size)
        cursor = G.size;
    uint64_t pos = cursor;
    uint64_t scanned = 0;
    uint64_t rows = 0;
    uint64_t budget = 4ull * 1024 * 1024;
    const char *stop = "end";
    uint64_t next = 0;
    buf_lit(out, "{\"schema_version\":1,\"items\":[");
    int before_run = 0;
    if (cursor >= 2) {
        uint8_t lo = G.map[cursor - 2], hi = G.map[cursor - 1];
        before_run = lo >= 32 && lo <= 126 && hi == 0;
    }
    while (pos + 1 < G.size) {
        if (scanned >= budget) {
            stop = "scan_limit";
            next = pos;
            break;
        }
        uint8_t lo = G.map[pos], hi = G.map[pos + 1];
        if (!(lo >= 32 && lo <= 126 && hi == 0)) {
            pos += 2;
            scanned += 2;
            continue;
        }
        uint64_t start = pos;
        uint64_t chars = 0;
        uint8_t preview[160];
        uint64_t preview_len = 0;
        int truncated = 0;
        int run_before = (start == cursor) && before_run;
        int generated = 0;
        while (pos + 1 < G.size) {
            lo = G.map[pos];
            hi = G.map[pos + 1];
            if (!(lo >= 32 && lo <= 126 && hi == 0))
                break;
            if (chars < 160) {
                preview[chars] = lo;
                preview_len = chars + 1;
            } else {
                truncated = 1;
            }
            chars++;
            pos += 2;
            scanned += 2;
            if (chars > 1024 * 1024) {
                truncated = 1;
                break;
            }
        }
        if (chars < 4) {
            if (pos + 1 < G.size) {
                pos += 2;
                scanned += 2;
            }
            continue;
        }
        if (rows == limit) {
            stop = "page_limit";
            next = start;
            break;
        }
        if (rows) buf_ch(out, ',');
        buf_ch(out, '{');
        int f = 1;
        buf_hex_field(out, "file_offset", start, &f);
        buf_key(out, "text", &f);
        buf_json_str(out, preview, (size_t)preview_len);
        if (truncated) {
            buf_key(out, "length", &f);
            buf_dec(out, chars);
            buf_key(out, "preview_truncated", &f);
            buf_lit(out, "true");
        }
        if (run_before) {
            buf_key(out, "continues_before", &f);
            buf_lit(out, "true");
        }
        buf_ch(out, '}');
        rows++;
        generated = 1;
        (void)generated;
        if (pos + 1 >= G.size)
            break;
        if (rows >= limit) {
            /* Look at the next printable pair; if none, finish cleanly. */
            uint64_t p2 = pos;
            while (p2 + 1 < G.size) {
                uint8_t l2 = G.map[p2], h2 = G.map[p2 + 1];
                if (l2 >= 32 && l2 <= 126 && h2 == 0)
                    break;
                p2 += 2;
            }
            if (p2 + 1 < G.size) {
                stop = "page_limit";
                next = p2;
            }
            break;
        }
        if (scanned >= budget) {
            stop = "scan_limit";
            next = pos;
            break;
        }
    }
    buf_lit(out, "],\"stop_reason\":");
    buf_ch(out, '"');
    buf_lit(out, stop);
    buf_ch(out, '"');
    if (next) {
        buf_lit(out, ",\"next_cursor\":\"");
        buf_hex(out, next);
        buf_ch(out, '"');
    }
    buf_ch(out, '}');
    return AN_OK;
}

typedef struct {
    uint64_t off;
    uint64_t size;
    uint64_t va;
    const RexSec *sec;
} StrRegion;

typedef struct {
    uint64_t start;
    uint64_t end;
    uint64_t length;
    const char *encoding;
    uint8_t preview[160];
    size_t preview_len;
} StrHit;

static int str_region_cmp(const void *a, const void *b)
{
    const StrRegion *x = a, *y = b;
    if (x->off < y->off) return -1;
    if (x->off > y->off) return 1;
    return 0;
}

static StrRegion *str_collect_regions(size_t *n_out)
{
    *n_out = 0;
    load_sections();
    int have_exec = 0;
    if (G.sec_valid && G.secs) {
        for (size_t i = 0; i < G.shnum; ++i) {
            const RexSec *s = &G.secs[i];
            if ((s->flags & 4) && s->type != 8 && s->size > 0
                && s->off <= G.size && s->size <= G.size - s->off) {
                have_exec = 1;
                break;
            }
        }
    }
    if (!have_exec || !G.sec_valid || !G.secs) {
        StrRegion *r = calloc(1, sizeof *r);
        if (!r)
            return NULL;
        r[0].off = 0;
        r[0].size = G.size;
        r[0].va = 0;
        r[0].sec = NULL;
        *n_out = 1;
        return r;
    }
    size_t cap = 0, n = 0;
    StrRegion *regs = NULL;
    for (size_t i = 0; i < G.shnum && n < 1024; ++i) {
        const RexSec *s = &G.secs[i];
        if ((s->flags & 4) || s->type == 8 || s->size == 0)
            continue;
        if (s->off > G.size || s->size > G.size - s->off)
            continue;
        if (n == cap) {
            size_t nc = cap ? cap * 2 : 16;
            StrRegion *next = realloc(regs, nc * sizeof *next);
            if (!next)
                break;
            regs = next;
            cap = nc;
        }
        regs[n++] = (StrRegion){ s->off, s->size, s->addr, s };
    }
    if (n == 0) {
        free(regs);
        StrRegion *r = calloc(1, sizeof *r);
        if (!r)
            return NULL;
        r[0].off = 0;
        r[0].size = G.size;
        *n_out = 1;
        return r;
    }
    if (n > 1)
        qsort(regs, n, sizeof *regs, str_region_cmp);
    *n_out = n;
    return regs;
}

static int bytes_find_from(const uint8_t *hay, size_t hlen, size_t start,
                           const uint8_t *pat, size_t plen, int icase,
                           size_t *out)
{
    if (plen == 0 || start > hlen || plen > hlen - start)
        return 0;
    if (!icase) {
        const uint8_t *hit = memmem(hay + start, hlen - start, pat, plen);
        if (!hit)
            return 0;
        *out = (size_t)(hit - hay);
        return 1;
    }
    for (size_t i = start; i + plen <= hlen; ++i) {
        size_t k = 0;
        while (k < plen) {
            uint8_t a = hay[i + k], b = pat[k];
            if (a >= 'A' && a <= 'Z') a = (uint8_t)(a + 32);
            if (b >= 'A' && b <= 'Z') b = (uint8_t)(b + 32);
            if (a != b)
                break;
            k++;
        }
        if (k == plen) {
            *out = i;
            return 1;
        }
    }
    return 0;
}

/* Find the next genuine string containing q in a region. ASCII and UTF-16LE
   are matched independently and merged in file-offset order. */
static int str_find_hit(const StrRegion *r, uint64_t pos, const uint8_t *q,
                        size_t ql, int icase, StrHit *hit)
{
    if (!r || !G.map || r->size == 0 || pos >= r->off + r->size)
        return 0;
    int ascii_ok = 1, utf_ok = 1;
    for (size_t i = 0; i < ql; ++i) {
        if (q[i] < 0x20 || q[i] > 0x7e)
            ascii_ok = 0;
        if (q[i] < 0x20 || q[i] >= 0x80)
            utf_ok = 0;
    }
    uint8_t upat[512];
    if (ql * 2 > sizeof upat)
        utf_ok = 0;
    if (utf_ok) {
        for (size_t i = 0; i < ql; ++i) {
            upat[i * 2] = q[i];
            upat[i * 2 + 1] = 0;
        }
    }
    const uint8_t *base = G.map + r->off;
    size_t rlen = (size_t)r->size;
    size_t start_rel = pos <= r->off ? 0 : (size_t)(pos - r->off);
    size_t apos = start_rel, upos = start_rel;
    int a_done = !ascii_ok, u_done = !utf_ok;
    for (size_t guard = 0; guard < 1000000 && (!a_done || !u_done); ++guard) {
        size_t ahit = 0, uhit = 0;
        int have_a = 0, have_u = 0;
        if (!a_done)
            have_a = bytes_find_from(base, rlen, apos, q, ql, icase, &ahit);
        if (!u_done)
            have_u = bytes_find_from(base, rlen, upos, upat, ql * 2, icase, &uhit);
        if (!have_a && !have_u)
            break;
        int choose_a = have_a && (!have_u || ahit <= uhit);
        if (choose_a) {
            size_t lo = ahit, hi = ahit + ql;
            while (lo > 0 && base[lo - 1] >= 0x20 && base[lo - 1] <= 0x7e)
                lo--;
            while (hi < rlen && base[hi] >= 0x20 && base[hi] <= 0x7e)
                hi++;
            if (hi - lo >= 4 && hi - lo >= ql) {
                hit->start = r->off + lo;
                hit->end = r->off + hi;
                hit->length = hi - lo;
                hit->encoding = "ascii";
                hit->preview_len = hi - lo < 160 ? hi - lo : 160;
                memcpy(hit->preview, base + lo, hit->preview_len);
                return 1;
            }
            apos = ahit + 1;
        } else {
            size_t lo = uhit, hi = uhit + ql * 2;
            while (lo >= 2 && base[lo - 2] >= 0x20 && base[lo - 2] <= 0x7e
                   && base[lo - 1] == 0)
                lo -= 2;
            while (hi + 1 < rlen && base[hi] >= 0x20 && base[hi] <= 0x7e
                   && base[hi + 1] == 0)
                hi += 2;
            size_t chars = (hi - lo) / 2;
            if (chars >= 4 && chars >= ql) {
                hit->start = r->off + lo;
                hit->end = r->off + hi;
                hit->length = chars;
                hit->encoding = "utf16le";
                size_t shown = chars < 160 ? chars : 160;
                for (size_t i = 0; i < shown; ++i)
                    hit->preview[i] = base[lo + i * 2];
                hit->preview_len = shown;
                return 1;
            }
            upos = uhit + 1;
        }
    }
    return 0;
}

static int str_hit_va(const StrRegion *r, uint64_t off, uint64_t *va_out)
{
    if (r->sec && r->sec->addr) {
        *va_out = r->sec->addr + (off - r->off);
        return 1;
    }
    return off_to_va(off, va_out);
}

static void str_emit_row_prefix(Buf *out, const StrRegion *r, const StrHit *h,
                                int *f)
{
    buf_hex_field(out, "file_offset", h->start, f);
    uint64_t va = 0;
    if (str_hit_va(r, h->start, &va))
        buf_hex_field(out, "va", va, f);
    if (r->sec && r->sec->name_len)
        buf_str_field(out, "section", r->sec->name, r->sec->name_len, f);
    buf_key(out, "encoding", f);
    buf_json_cstr(out, h->encoding, strlen(h->encoding));
    buf_dec_field(out, "length", h->length, f);
    buf_key(out, "preview", f);
    buf_json_str(out, h->preview, h->preview_len);
}

static int emit_search_query(Buf *out, uint64_t mode, uint64_t cursor, uint64_t limit,
                             const uint8_t *query, size_t query_len)
{
    if (limit == 0 || limit > 256)
        return AN_ERR_ARGS;
    if (!query || query_len == 0 || query_len > 256)
        return AN_ERR_ARGS;
    if (mode == 0) {
        if (cursor > G.size)
            return AN_ERR_CURSOR;
        size_t nreg = 0;
        StrRegion *regs = str_collect_regions(&nreg);
        if (!regs)
            return AN_ERR_OOM;
        buf_lit(out, "{\"schema_version\":1,\"mode\":\"string\",\"items\":[");
        uint64_t rows = 0;
        uint64_t next = 0;
        int more = 0;
        for (size_t ri = 0; ri < nreg && !more; ++ri) {
            const StrRegion *r = &regs[ri];
            if (r->off + r->size <= cursor)
                continue;
            uint64_t pos = cursor > r->off ? cursor : r->off;
            while (pos < r->off + r->size) {
                StrHit hit;
                if (!str_find_hit(r, pos, query, query_len, 0, &hit))
                    break;
                if (hit.start < cursor) {
                    pos = hit.end;
                    continue;
                }
                if (rows == limit) {
                    next = hit.start;
                    more = 1;
                    break;
                }
                if (rows) buf_ch(out, ',');
                buf_ch(out, '{');
                int f = 1;
                str_emit_row_prefix(out, r, &hit, &f);
                buf_ch(out, '}');
                rows++;
                pos = hit.end;
            }
        }
        free(regs);
        buf_lit(out, "],\"stop_reason\":");
        buf_ch(out, '"');
        buf_lit(out, more ? "page_limit" : "end");
        buf_ch(out, '"');
        if (more) {
            buf_lit(out, ",\"next_cursor\":\"");
            buf_hex(out, next);
            buf_ch(out, '"');
        }
        buf_ch(out, '}');
        return AN_OK;
    }
    if (mode == 2) {
        uint8_t pattern[128];
        size_t plen = query_len;
        if (!parse_hex_pattern(query, query_len, pattern, sizeof pattern, &plen))
            return AN_ERR_ARGS;
        if (cursor > G.size)
            return AN_ERR_CURSOR;
        buf_lit(out, "{\"schema_version\":1,\"mode\":\"bytes\",\"items\":[");
        uint64_t rows = 0;
        uint64_t pos = cursor;
        uint64_t next = 0;
        int more = 0;
        while (pos <= G.size && G.size - pos >= plen) {
            const uint8_t *hit = memmem(G.map + pos, (size_t)(G.size - pos), pattern, plen);
            if (!hit)
                break;
            uint64_t off = (uint64_t)(hit - G.map);
            if (rows == limit) {
                next = off;
                more = 1;
                break;
            }
            if (rows) buf_ch(out, ',');
            buf_ch(out, '{');
            int f = 1;
            buf_hex_field(out, "file_offset", off, &f);
            uint64_t va = 0;
            if (off_to_va(off, &va))
                buf_hex_field(out, "va", va, &f);
            const RexSec *sec = NULL;
            load_sections();
            if (G.sec_valid && G.secs) {
                for (size_t si = 0; si < G.shnum; ++si) {
                    const RexSec *s = &G.secs[si];
                    if (s->type == 0 || s->type == 8) continue;
                    if (s->off <= off && off - s->off < s->size) {
                        sec = s;
                        break;
                    }
                }
            }
            if (sec) {
                buf_key(out, "section", &f);
                buf_json_str(out, sec->name, sec->name_len);
            }
            buf_ch(out, '}');
            rows++;
            pos = off + 1;
        }
        buf_lit(out, "],\"stop_reason\":");
        buf_ch(out, '"');
        buf_lit(out, more ? "page_limit" : "end");
        buf_ch(out, '"');
        if (more) {
            buf_lit(out, ",\"next_cursor\":\"");
            buf_hex(out, next);
            buf_ch(out, '"');
        }
        buf_ch(out, '}');
        return AN_OK;
    }
    if (mode == 1) {
        load_sections();
        buf_lit(out, "{\"schema_version\":1,\"mode\":\"symbol\",\"items\":[");
        uint64_t rows = 0;
        uint64_t global = 0;
        int more = 0;
        uint64_t next = 0;
        if (G.sec_valid && G.secs) {
            uint32_t syment = elf_sym_entsize();
            for (size_t si = 0; si < G.shnum && !more; ++si) {
                const RexSec *ss = &G.secs[si];
                if (ss->type != 2 && ss->type != 11)
                    continue;
                if (ss->entsize != syment || ss->off > G.size || ss->size > G.size - ss->off)
                    continue;
                const RexSec *strsec = section_by_index(ss->link);
                if (!strsec || strsec->type != 3 || strsec->off > G.size
                    || strsec->size > G.size - strsec->off)
                    continue;
                uint64_t count = ss->size / syment;
                const uint8_t *tab = G.map + ss->off;
                const char *table = ss->type == 11 ? "dynsym" : "symtab";
                for (uint64_t i = 0; i < count; ++i, ++global) {
                    if (global < cursor)
                        continue;
                    const uint8_t *p = tab + i * syment;
                    uint32_t noff = elf_sym_name(p);
                    if (noff == 0)
                        continue;
                    const uint8_t *nm = NULL;
                    size_t nl = 0;
                    str_at(G.map + strsec->off, (size_t)strsec->size, noff, &nm, &nl);
                    if (nl == 0 || nl < query_len)
                        continue;
                    int match = 0;
                    for (size_t k = 0; k + query_len <= nl; ++k) {
                        if (memcmp(nm + k, query, query_len) == 0) {
                            match = 1;
                            break;
                        }
                    }
                    if (!match)
                        continue;
                    if (rows == limit) {
                        next = global;
                        more = 1;
                        break;
                    }
                    if (rows) buf_ch(out, ',');
                    buf_ch(out, '{');
                    int f = 1;
                    int valid = rex_utf8_valid(nm, nl);
                    buf_key(out, "name", &f);
                    if (valid) {
                        buf_json_str(out, nm, nl);
                    } else {
                        buf_ch(out, '"');
                        static const char hx[] = "0123456789abcdef";
                        for (size_t k = 0; k < nl; ++k) {
                            buf_ch(out, hx[nm[k] >> 4]);
                            buf_ch(out, hx[nm[k] & 15]);
                        }
                        buf_ch(out, '"');
                        buf_key(out, "name_encoding", &f);
                        buf_json_cstr(out, "hex", 3);
                    }
                    buf_key(out, "table", &f);
                    buf_json_cstr(out, table, strlen(table));
                    buf_hex_field(out, "value", elf_sym_value(p), &f);
                    buf_hex_field(out, "size", elf_sym_size(p), &f);
                    buf_dec_field(out, "binding", elf_sym_info(p) >> 4, &f);
                    buf_dec_field(out, "symbol_type", elf_sym_info(p) & 15, &f);
                    buf_dec_field(out, "section", elf_sym_shndx(p), &f);
                    buf_ch(out, '}');
                    rows++;
                }
            }
        }
        buf_lit(out, "],\"stop_reason\":");
        buf_ch(out, '"');
        buf_lit(out, more ? "page_limit" : "end");
        buf_ch(out, '"');
        if (more) {
            buf_lit(out, ",\"next_cursor\":\"");
            buf_hex(out, next);
            buf_ch(out, '"');
        }
        buf_ch(out, '}');
        return AN_OK;
    }
    return AN_ERR_ARGS;
}

/* --------------------------------------------------- intent search queries */

typedef struct {
    uint64_t addr;
    uint64_t size;
    uint64_t off;
    const RexSec *sec;
} ExecSecRef;

static int exec_sec_cmp(const void *a, const void *b)
{
    const ExecSecRef *x = a, *y = b;
    if (x->addr < y->addr) return -1;
    if (x->addr > y->addr) return 1;
    return 0;
}

static ExecSecRef *collect_exec_sections(size_t *n_out)
{
    *n_out = 0;
    load_sections();
    if (!G.sec_valid || !G.secs)
        return NULL;
    size_t cap = 0, n = 0;
    ExecSecRef *arr = NULL;
    for (size_t i = 0; i < G.shnum && n < 256; ++i) {
        const RexSec *s = &G.secs[i];
        if (!(s->flags & 4) || s->type == 8 || s->size == 0)
            continue;
        if (s->off > G.size || s->size > G.size - s->off)
            continue;
        if (n == cap) {
            size_t nc = cap ? cap * 2 : 8;
            ExecSecRef *next = realloc(arr, nc * sizeof *next);
            if (!next)
                break;
            arr = next;
            cap = nc;
        }
        arr[n++] = (ExecSecRef){ s->addr, s->size, s->off, s };
    }
    if (n > 1)
        qsort(arr, n, sizeof *arr, exec_sec_cmp);
    *n_out = n;
    return arr;
}

static int ascii_lower_eq(uint8_t a, uint8_t b, int icase)
{
    if (icase) {
        if (a >= 'A' && a <= 'Z') a = (uint8_t)(a + 32);
        if (b >= 'A' && b <= 'Z') b = (uint8_t)(b + 32);
    }
    return a == b;
}

static int wild_match(const uint8_t *pat, size_t plen, const uint8_t *s,
                      size_t slen, int icase)
{
    size_t pi = 0, si = 0;
    size_t star = (size_t)-1, mark = 0;
    while (si < slen) {
        if (pi < plen && (pat[pi] == '?'
                          || ascii_lower_eq(pat[pi], s[si], icase))) {
            pi++;
            si++;
        } else if (pi < plen && pat[pi] == '*') {
            star = pi++;
            mark = si;
        } else if (star != (size_t)-1) {
            pi = star + 1;
            si = ++mark;
        } else {
            return 0;
        }
    }
    while (pi < plen && pat[pi] == '*')
        pi++;
    return pi == plen;
}

static int named_eq(const char *a, size_t al, const char *b)
{
    size_t bl = strlen(b);
    size_t i = 0, j = 0;
    while (i < al || j < bl) {
        while (i < al && (a[i] == '_' || a[i] == '-' || a[i] == ' ')) i++;
        while (j < bl && (b[j] == '_' || b[j] == '-' || b[j] == ' ')) j++;
        if (i >= al || j >= bl)
            return i >= al && j >= bl;
        uint8_t ca = (uint8_t)a[i++], cb = (uint8_t)b[j++];
        if (ca >= 'A' && ca <= 'Z') ca = (uint8_t)(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = (uint8_t)(cb + 32);
        if (ca != cb)
            return 0;
    }
    return 1;
}

static int parse_constant_query(const uint8_t *q, size_t qlen, uint64_t *val_out,
                                const char **kind_out)
{
    while (qlen && (*q == ' ' || *q == '\t')) { q++; qlen--; }
    while (qlen && (q[qlen - 1] == ' ' || q[qlen - 1] == '\t')) qlen--;
    if (!qlen || qlen > 128)
        return 0;
    if (qlen > 2 && q[0] == '0' && (q[1] == 'x' || q[1] == 'X')) {
        uint64_t v = 0;
        for (size_t i = 2; i < qlen; ++i) {
            uint8_t c = q[i];
            uint64_t d;
            if (c >= '0' && c <= '9') d = (uint64_t)(c - '0');
            else if (c >= 'a' && c <= 'f') d = (uint64_t)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') d = (uint64_t)(c - 'A' + 10);
            else return 0;
            if (v > (UINT64_MAX >> 4)) return 0;
            v = (v << 4) | d;
        }
        *val_out = v;
        if (kind_out) *kind_out = "hex";
        return 1;
    }
    int neg = 0;
    size_t p = 0;
    if (q[0] == '-') { neg = 1; p = 1; }
    if (p < qlen) {
        int alldig = 1;
        uint64_t v = 0;
        for (size_t i = p; i < qlen; ++i) {
            if (q[i] < '0' || q[i] > '9') { alldig = 0; break; }
            uint64_t d = (uint64_t)(q[i] - '0');
            if (v > (UINT64_MAX - d) / 10) { alldig = 0; break; }
            v = v * 10 + d;
        }
        if (alldig) {
            *val_out = neg ? (uint64_t)(0 - v) : v;
            if (kind_out) *kind_out = "decimal";
            return 1;
        }
    }
    static const struct { const char *name; uint64_t val; } named[] = {
        { "fnv_offset", 0x811c9dc5ull },
        { "fnv_offset_basis", 0x811c9dc5ull },
        { "fnv1a_offset", 0x811c9dc5ull },
        { "fnv_prime", 0x01000193ull },
        { "fnv_prime_32", 0x01000193ull },
        { "fnv32_offset", 0x811c9dc5ull },
        { "fnv32_prime", 0x01000193ull },
        { "fnv64_offset", 0xcbf29ce484222325ull },
        { "fnv64_prime", 0x100000001b3ull },
        { "crc32_poly", 0x04c11db7ull },
        { "crc32_polynomial", 0x04c11db7ull },
        { "crc32_poly_reflected", 0xedb88320ull },
        { "crc32_reflected", 0xedb88320ull },
        { "magic_elf", 0x7f454c46ull },
        { "elf_magic", 0x7f454c46ull },
        { "magic_mz", 0x5a4dull },
        { "dos_magic", 0x5a4dull },
        { "magic_macho", 0xfeedfacfull },
        { "macho_magic", 0xfeedfacfull },
        { "magic_zip", 0x04034b50ull },
        { "magic_png", 0x89504e47ull },
        { "magic_gzip", 0x1f8bull },
        { "gzip_magic", 0x1f8bull },
        { "magic_jpeg", 0xffd8ffull },
        { "magic_dex", 0x6465780aull },
        { "magic_class", 0xcafebabeull },
        { "magic_wasm", 0x6d736100ull },
    };
    for (size_t i = 0; i < sizeof named / sizeof named[0]; ++i) {
        if (named_eq((const char *)q, qlen, named[i].name)) {
            *val_out = named[i].val;
            if (kind_out) *kind_out = "named";
            return 1;
        }
    }
    return 0;
}

static void emit_insn_context_fields(Buf *out, uint64_t va, uint64_t foff,
                                     const cs_insn *ci, const RexSec *sec,
                                     int *f)
{
    buf_hex_field(out, "va", va, f);
    buf_hex_field(out, "file_offset", foff, f);
    if (sec && sec->name_len)
        buf_str_field(out, "section", sec->name, sec->name_len, f);
    static const char hx[] = "0123456789abcdef";
    buf_key(out, "bytes", f);
    buf_ch(out, '"');
    for (uint16_t i = 0; i < ci->size; ++i) {
        buf_ch(out, hx[ci->bytes[i] >> 4]);
        buf_ch(out, hx[ci->bytes[i] & 15]);
    }
    buf_ch(out, '"');
    buf_key(out, "mnemonic", f);
    buf_json_cstr(out, ci->mnemonic, strlen(ci->mnemonic));
    buf_key(out, "operands", f);
    buf_json_cstr(out, ci->op_str, strlen(ci->op_str));
    buf_key(out, "text", f);
    char text[256];
    int tn = snprintf(text, sizeof text, "%s%s%s", ci->mnemonic,
                      ci->op_str[0] ? " " : "", ci->op_str);
    if (tn < 0) tn = 0;
    if ((size_t)tn >= sizeof text) tn = (int)sizeof text - 1;
    buf_json_str(out, (const uint8_t *)text, (size_t)tn);
    RexFunc ff;
    if (fast_resolve_func(va, &ff, 1)) {
        buf_hex_field(out, "function", ff.addr, f);
        buf_key(out, "function_name", f);
        emit_func_name(out, &ff);
    }
}

__attribute__((noinline)) static int emit_search_constants_query(Buf *out, uint64_t cursor,
                                       uint64_t limit, const uint8_t *q,
                                       size_t qlen)
{
    if (limit == 0 || limit > 256)
        return AN_ERR_ARGS;
    uint64_t value = 0;
    const char *qkind = "hex";
    if (!parse_constant_query(q, qlen, &value, &qkind))
        return AN_ERR_ARGS;
    size_t nsec = 0;
    ExecSecRef *secs = collect_exec_sections(&nsec);
    if (!secs && nsec == 0) {
        buf_lit(out, "{\"schema_version\":1,\"query\":");
        buf_json_str(out, q, qlen);
        buf_lit(out, ",\"query_kind\":\"");
        buf_lit(out, qkind);
        buf_lit(out, "\",\"value_hex\":");
        buf_hex_str(out, value);
        buf_lit(out, ",\"items\":[],\"stop_reason\":\"end\"}");
        return AN_OK;
    }
    if (!cfg_ensure_handle()) {
        free(secs);
        return AN_ERR_OOM;
    }
    buf_lit(out, "{\"schema_version\":1,\"query\":");
    buf_json_str(out, q, qlen);
    buf_lit(out, ",\"query_kind\":");
    buf_json_cstr(out, qkind, strlen(qkind));
    buf_lit(out, ",\"value_hex\":");
    buf_hex_str(out, value);
    buf_lit(out, ",\"items\":[");
    uint64_t rows = 0, scanned = 0;
    uint64_t budget = 64ull * 1024 * 1024;
    uint64_t next_cursor = 0;
    int has_more = 0, scan_limited = 0;
    const char *stop = "end";
    for (size_t si = 0; si < nsec && !has_more; ++si) {
        const ExecSecRef *er = &secs[si];
        if (er->addr + er->size <= cursor)
            continue;
        uint64_t start = cursor > er->addr ? cursor : er->addr;
        if (start >= er->addr + er->size)
            continue;
        uint64_t rel = start - er->addr;
        uint64_t off = er->off + rel;
        const uint8_t *ptr = G.map + off;
        size_t left = (size_t)(er->size - rel);
        uint64_t addr = start;
        while (left > 0) {
            uint64_t insn_va = addr;
            uint64_t before = left;
            if (!cs_disasm_iter(G.cfg_handle, &ptr, &left, &addr, G.cfg_insn)) {
                if (left <= 1) { left = 0; break; }
                ptr++; left--; addr++;
                if (scanned + 1 > budget) { scan_limited = 1; break; }
                scanned++;
                continue;
            }
            scanned += before - left;
            const cs_insn *ci = G.cfg_insn;
            if (!ci->detail || !arch_is_x86())
                goto const_next;
            const cs_x86 *x = &ci->detail->x86;
            int match_idx = -1;
            int match_kind = 0;
            uint64_t match_val = 0;
            int match_width = 0;
            for (uint8_t oi = 0; oi < x->op_count; ++oi) {
                const cs_x86_op *op = &x->operands[oi];
                uint64_t v = 0;
                int width = 0;
                int kind = 0;
                if (op->type == X86_OP_IMM) {
                    v = (uint64_t)op->imm;
                    width = x->encoding.imm_size ? x->encoding.imm_size * 8
                                                 : op->size * 8;
                    kind = 1;
                } else if (op->type == X86_OP_MEM && x->encoding.disp_size) {
                    v = (uint64_t)op->mem.disp;
                    width = x->encoding.disp_size * 8;
                    kind = 2;
                } else {
                    continue;
                }
                if (width <= 0 || width > 64) width = 64;
                uint64_t mask = width >= 64 ? UINT64_MAX
                                            : ((1ull << width) - 1);
                if (v != value && (v & mask) != (value & mask))
                    continue;
                match_idx = (int)oi;
                match_kind = kind;
                match_val = v;
                match_width = width;
                break;
            }
            if (match_idx < 0)
                goto const_next;
            if (rows == limit) {
                has_more = 1;
                next_cursor = insn_va;
                break;
            }
            if (rows) buf_ch(out, ',');
            buf_ch(out, '{');
            int f = 1;
            emit_insn_context_fields(out, insn_va, er->off + (insn_va - er->addr),
                                     ci, er->sec, &f);
            buf_dec_field(out, "operand_index", (uint64_t)match_idx, &f);
            buf_key(out, "operand_kind", &f);
            buf_json_cstr(out, match_kind == 1 ? "immediate" : "displacement",
                          match_kind == 1 ? 9 : 12);
            buf_dec_field(out, "operand_width", (uint64_t)match_width, &f);
            buf_hex_field(out, "matched_value", match_val, &f);
            buf_ch(out, '}');
            rows++;
        const_next:
            if (scanned >= budget && left > 0) { scan_limited = 1; break; }
        }
    }
    free(secs);
    if (has_more) stop = "page_limit";
    else if (scan_limited) stop = "scan_limit";
    buf_lit(out, "],\"stop_reason\":");
    buf_json_cstr(out, stop, strlen(stop));
    if (has_more) {
        buf_lit(out, ",\"next_cursor\":");
        buf_hex_str(out, next_cursor);
    }
    buf_ch(out, '}');
    return AN_OK;
}

static const RexImportSlot *resolve_insn_import(const cs_insn *ci,
                                                uint64_t *target_out,
                                                int *via_stub_out)
{
    if (!ci || !ci->detail)
        return NULL;
    uint64_t tgt = 0;
    int is_call = arch_insn_is_call(ci);
    int is_jump = arch_insn_is_jump(ci);
    if ((is_call || is_jump) && arch_insn_imm_target(ci, &tgt) && tgt) {
        const RexImportSlot *s = import_find_stub(tgt);
        if (s) {
            if (target_out) *target_out = tgt;
            if (via_stub_out) *via_stub_out = 1;
            return s;
        }
    }
    uint64_t memt = 0;
    if (insn_mem_ref_target(ci, &memt) && memt) {
        const RexImportSlot *s = import_find_slot(memt);
        if (s) {
            if (target_out) *target_out = memt;
            if (via_stub_out) *via_stub_out = 0;
            return s;
        }
    }
    return NULL;
}

__attribute__((noinline)) static int emit_search_instructions_query(Buf *out, uint64_t cursor,
                                          uint64_t limit, const uint8_t *pattern,
                                          size_t plen, int ignore_case)
{
    if (limit == 0 || limit > 256)
        return AN_ERR_ARGS;
    while (plen && (*pattern == ' ' || *pattern == '\t')) { pattern++; plen--; }
    while (plen && (pattern[plen - 1] == ' ' || pattern[plen - 1] == '\t')) plen--;
    if (!plen)
        return AN_ERR_ARGS;
    size_t mlen = 0;
    while (mlen < plen && pattern[mlen] != ' ' && pattern[mlen] != '\t') mlen++;
    const uint8_t *mn_pat = pattern;
    size_t mn_len = mlen;
    const uint8_t *op_pat = pattern + mlen;
    size_t op_len = plen - mlen;
    while (op_len && (*op_pat == ' ' || *op_pat == '\t')) { op_pat++; op_len--; }
    while (op_len && (op_pat[op_len - 1] == ' ' || op_pat[op_len - 1] == '\t')) op_len--;
    int import_pat = op_len >= 2 && op_pat[0] == '-' && op_pat[1] == '>';
    if (import_pat) { op_pat += 2; op_len -= 2;
        while (op_len && (*op_pat == ' ' || *op_pat == '\t')) { op_pat++; op_len--; }
        while (op_len && (op_pat[op_len - 1] == ' ' || op_pat[op_len - 1] == '\t')) op_len--;
    }
    size_t nsec = 0;
    ExecSecRef *secs = collect_exec_sections(&nsec);
    if (!cfg_ensure_handle()) { free(secs); return AN_ERR_OOM; }
    buf_lit(out, "{\"schema_version\":1,\"pattern\":");
    buf_json_str(out, pattern, plen);
    buf_lit(out, ",\"items\":[");
    uint64_t rows = 0, scanned = 0;
    uint64_t budget = 64ull * 1024 * 1024;
    uint64_t next_cursor = 0;
    int has_more = 0, scan_limited = 0;
    const char *stop = "end";
    for (size_t si = 0; si < nsec && !has_more; ++si) {
        const ExecSecRef *er = &secs[si];
        if (er->addr + er->size <= cursor)
            continue;
        uint64_t start = cursor > er->addr ? cursor : er->addr;
        if (start >= er->addr + er->size)
            continue;
        uint64_t rel = start - er->addr;
        const uint8_t *ptr = G.map + er->off + rel;
        size_t left = (size_t)(er->size - rel);
        uint64_t addr = start;
        while (left > 0) {
            uint64_t insn_va = addr;
            uint64_t before = left;
            if (!cs_disasm_iter(G.cfg_handle, &ptr, &left, &addr, G.cfg_insn)) {
                if (left <= 1) { left = 0; break; }
                ptr++; left--; addr++;
                if (scanned + 1 > budget) { scan_limited = 1; break; }
                scanned++;
                continue;
            }
            scanned += before - left;
            const cs_insn *ci = G.cfg_insn;
            if (mn_len && !wild_match(mn_pat, mn_len,
                                      (const uint8_t *)ci->mnemonic,
                                      strlen(ci->mnemonic), ignore_case))
                continue;
            uint64_t target_va = 0;
            int via_stub = 0;
            const RexImportSlot *imp = resolve_insn_import(ci, &target_va, &via_stub);
            if (import_pat) {
                if (!imp || !imp->name || !imp->name_len)
                    continue;
                if (!wild_match(op_pat, op_len, imp->name, imp->name_len,
                                ignore_case))
                    continue;
            } else if (op_len) {
                if (!wild_match(op_pat, op_len, (const uint8_t *)ci->op_str,
                                strlen(ci->op_str), ignore_case))
                    continue;
            }
            if (rows == limit) {
                has_more = 1;
                next_cursor = insn_va;
                break;
            }
            if (rows) buf_ch(out, ',');
            buf_ch(out, '{');
            int f = 1;
            emit_insn_context_fields(out, insn_va, er->off + (insn_va - er->addr),
                                     ci, er->sec, &f);
            if (imp) {
                buf_key(out, "resolved_import", &f);
                buf_ch(out, '{');
                int iff = 1;
                buf_key(out, "name", &iff);
                if (imp->name && imp->name_len)
                    buf_json_str(out, imp->name, imp->name_len);
                else
                    buf_lit(out, "\"\"");
                if (imp->library && imp->library_len)
                    buf_str_field(out, "library", imp->library, imp->library_len, &iff);
                if (imp->has_va)
                    buf_hex_field(out, "slot", imp->va, &iff);
                else if (target_va)
                    buf_hex_field(out, "target", target_va, &iff);
                if (imp->has_stub)
                    buf_hex_field(out, "stub", imp->stub, &iff);
                if (imp->has_ordinal)
                    buf_dec_field(out, "ordinal", imp->ordinal, &iff);
                if (imp->has_hint)
                    buf_dec_field(out, "hint", imp->hint, &iff);
                buf_key(out, "source", &iff);
                const char *src = imp_source_name(imp->source);
                buf_json_cstr(out, src, strlen(src));
                buf_bool_field(out, "via_stub", via_stub, &iff);
                buf_ch(out, '}');
            }
            buf_ch(out, '}');
            rows++;
        }
        if (scanned >= budget && left > 0) scan_limited = 1;
    }
    free(secs);
    if (has_more) stop = "page_limit";
    else if (scan_limited) stop = "scan_limit";
    buf_lit(out, "],\"stop_reason\":");
    buf_json_cstr(out, stop, strlen(stop));
    if (has_more) {
        buf_lit(out, ",\"next_cursor\":");
        buf_hex_str(out, next_cursor);
    }
    buf_ch(out, '}');
    return AN_OK;
}

/* find_string: string -> reference/function join */

typedef struct {
    uint64_t va;
    int match_idx;
} FindStrVa;

typedef struct {
    int match_idx;
    uint64_t address;
    uint64_t target;
    uint8_t kind; /* 1 rip_relative, 2 immediate, 3 absolute_memory, 4 data_pointer */
    uint64_t insn_va;
    char mn[32];
    char op[160];
} FindStrRef;

static int find_str_va_cmp(const void *a, const void *b)
{
    const FindStrVa *x = a, *y = b;
    if (x->va < y->va) return -1;
    if (x->va > y->va) return 1;
    return x->match_idx - y->match_idx;
}

static const FindStrVa *find_str_va_lookup(const FindStrVa *arr, size_t n,
                                           uint64_t va)
{
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (arr[mid].va < va) lo = mid + 1; else hi = mid;
    }
    if (lo < n && arr[lo].va == va)
        return &arr[lo];
    return NULL;
}



typedef struct {
    uint32_t low;
    int match_idx;
} FindStrLow;

typedef struct {
    uint64_t va;
    uint64_t target;
    uint8_t kind;
    char mn[32];
    char op[160];
} FindStrInsnHit;

static int find_str_low_cmp(const void *a, const void *b)
{
    const FindStrLow *x = a, *y = b;
    if (x->low < y->low) return -1;
    if (x->low > y->low) return 1;
    return x->match_idx - y->match_idx;
}

static int findstr_validate_field(const ExecSecRef *er, size_t rel_pos,
                                  uint8_t field_size, uint64_t target,
                                  int match_idx, const FindStrVa *vas,
                                  size_t nva, FindStrInsnHit *out)
{
    if (!G.map || rel_pos >= er->size)
        return 0;
    size_t avail = (size_t)(er->size - rel_pos);
    if (avail < field_size)
        return 0;
    size_t first = rel_pos > 14 ? rel_pos - 14 : 0;
    for (size_t start = first; start <= rel_pos; ++start) {
        const uint8_t *cp = G.map + er->off + start;
        size_t clen = (size_t)(er->size - start);
        if (clen > 16) clen = 16;
        uint64_t a = er->addr + start;
        if (!cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn))
            continue;
        const cs_insn *ci = G.cfg_insn;
        if (!ci->detail || !arch_is_x86() || ci->size < field_size)
            continue;
        const cs_x86 *x = &ci->detail->x86;
        size_t field_off = rel_pos - start;
        uint8_t kind = 0;
        uint64_t tgt = 0;
        if (x->encoding.imm_size == field_size
            && x->encoding.imm_offset == field_off) {
            for (uint8_t oi = 0; oi < x->op_count; ++oi) {
                const cs_x86_op *op = &x->operands[oi];
                if (op->type == X86_OP_IMM && (uint64_t)op->imm == target) {
                    tgt = target;
                    kind = 2;
                    break;
                }
            }
        }
        if (!kind && x->encoding.disp_size == field_size
            && x->encoding.disp_offset == field_off) {
            for (uint8_t oi = 0; oi < x->op_count; ++oi) {
                const cs_x86_op *op = &x->operands[oi];
                if (op->type != X86_OP_MEM)
                    continue;
                uint64_t mt = 0;
                uint8_t mk = 0;
                if (op->mem.base == X86_REG_RIP) {
                    mt = (uint64_t)(ci->address + ci->size
                                    + (uint64_t)op->mem.disp);
                    mk = 1;
                } else if (op->mem.base == X86_REG_INVALID
                           && op->mem.index == X86_REG_INVALID) {
                    mt = (uint64_t)op->mem.disp;
                    mk = 3;
                }
                if (mk && mt == target) {
                    tgt = target;
                    kind = mk;
                    break;
                }
            }
        }
        if (!kind)
            continue;
        const FindStrVa *fv = find_str_va_lookup(vas, nva, tgt);
        if (!fv || fv->match_idx != match_idx)
            continue;
        memset(out, 0, sizeof *out);
        out->va = ci->address;
        out->target = tgt;
        out->kind = kind;
        size_t z = strnlen(ci->mnemonic, sizeof out->mn);
        if (z >= sizeof out->mn) z = sizeof out->mn - 1;
        memcpy(out->mn, ci->mnemonic, z);
        z = strnlen(ci->op_str, sizeof out->op);
        if (z >= sizeof out->op) z = sizeof out->op - 1;
        memcpy(out->op, ci->op_str, z);
        return 1;
    }
    return 0;
}

typedef struct {
    StrRegion region;
    StrHit hit;
    uint64_t va;
    int has_va;
} FindStrMatch;

static void findstr_copy_text(char *dst, size_t cap, const char *src)
{
    if (!cap)
        return;
    if (!src) {
        dst[0] = 0;
        return;
    }
    size_t z = strnlen(src, cap);
    if (z >= cap)
        z = cap - 1;
    memcpy(dst, src, z);
    dst[z] = 0;
}

__attribute__((noinline)) static int emit_find_string_query(Buf *out, uint64_t cursor, uint64_t limit,
                                  const uint8_t *q, size_t qlen, int ignore_case)
{
    if (limit == 0 || limit > 256)
        return AN_ERR_ARGS;
    if (!q || qlen == 0 || qlen > 256)
        return AN_ERR_ARGS;
    if (cursor > G.size)
        return AN_ERR_CURSOR;
    size_t nreg = 0;
    StrRegion *regs = str_collect_regions(&nreg);
    if (!regs)
        return AN_ERR_OOM;
    FindStrMatch *matches = calloc((size_t)limit + 1, sizeof *matches);
    if (!matches) { free(regs); return AN_ERR_OOM; }
    size_t nmatch = 0;
    int has_more = 0;
    uint64_t next_cursor = 0;
    for (size_t ri = 0; ri < nreg && !has_more; ++ri) {
        const StrRegion *r = &regs[ri];
        if (r->off + r->size <= cursor)
            continue;
        uint64_t pos = cursor > r->off ? cursor : r->off;
        while (pos < r->off + r->size) {
            StrHit hit;
            if (!str_find_hit(r, pos, q, qlen, ignore_case, &hit))
                break;
            if (hit.start < cursor) { pos = hit.end; continue; }
            if (nmatch >= limit) {
                has_more = 1;
                next_cursor = hit.start;
                break;
            }
            FindStrMatch *m = &matches[nmatch++];
            m->region = *r;
            m->hit = hit;
            m->has_va = str_hit_va(r, hit.start, &m->va);
            pos = hit.end;
        }
    }
    free(regs);
    FindStrVa *vas = NULL;
    size_t nva = 0;
    if (nmatch) {
        vas = calloc(nmatch, sizeof *vas);
        if (vas) {
            for (size_t i = 0; i < nmatch; ++i) {
                if (matches[i].has_va)
                    vas[nva++] = (FindStrVa){ matches[i].va, (int)i };
            }
            if (nva > 1)
                qsort(vas, nva, sizeof *vas, find_str_va_cmp);
        }
    }
    FindStrRef *refs = NULL;
    size_t nrefs = 0, caprefs = 0;
    int refs_truncated = 0, ref_scan_limited = 0;
    #define FINDSTR_ADD_REF(IDX, ADDR, TGT, KIND, MN, OP) do { \
        if (nrefs >= 4096) { refs_truncated = 1; break; } \
        if (nrefs == caprefs) { \
            size_t nc = caprefs ? caprefs * 2 : 64; \
            FindStrRef *nr = realloc(refs, nc * sizeof *nr); \
            if (!nr) { refs_truncated = 1; break; } \
            refs = nr; caprefs = nc; \
        } \
        FindStrRef *rf2 = &refs[nrefs++]; \
        memset(rf2, 0, sizeof *rf2); \
        rf2->match_idx = (IDX); rf2->address = (ADDR); rf2->target = (TGT); \
        rf2->kind = (KIND); rf2->insn_va = (ADDR); \
        findstr_copy_text(rf2->mn, sizeof rf2->mn, (MN)); \
        findstr_copy_text(rf2->op, sizeof rf2->op, (OP)); \
    } while (0)
    uint64_t va_bloom = 0;
    for (size_t vi = 0; vi < nva; ++vi)
        va_bloom |= 1ull << (matches[vas[vi].match_idx].va & 63);
    if (nva > 0 && arch_is_x86() && G.sec_valid && G.secs) {
        size_t nes = 0;
        ExecSecRef *es = collect_exec_sections(&nes);
        if (es && cfg_ensure_handle()) {
            FindStrLow *lows = calloc(nva, sizeof *lows);
            size_t nlows = 0;
            uint64_t low_bloom = 0;
            if (lows) {
                for (size_t i = 0; i < nva; ++i) {
                    uint64_t tv = matches[vas[i].match_idx].va;
                    uint32_t lv = (uint32_t)tv;
                    low_bloom |= 1ull << (lv & 63);
                    lows[nlows++] = (FindStrLow){ lv, vas[i].match_idx };
                }
                if (nlows > 1)
                    qsort(lows, nlows, sizeof *lows, find_str_low_cmp);
            }
            uint64_t budget = 32ull * 1024 * 1024;
            uint64_t scanned = 0;
            for (size_t si = 0; si < nes && !refs_truncated; ++si) {
                if (scanned >= budget) { ref_scan_limited = 1; break; }
                const ExecSecRef *er = &es[si];
                uint64_t avail = er->size;
                if (avail > budget - scanned) avail = budget - scanned;
                if (avail < 4)
                    continue;
                const uint8_t *base = G.map + er->off;
                for (uint64_t p = 0; p + 4 <= avail && !refs_truncated; ++p) {
                    uint32_t v32 = rex_rd32(base + p);
                    if (lows && (low_bloom & (1ull << (v32 & 63)))) {
                        size_t lo = 0, hi = nlows;
                        while (lo < hi) {
                            size_t mid = lo + (hi - lo) / 2;
                            if (lows[mid].low < v32) lo = mid + 1; else hi = mid;
                        }
                        for (size_t li = lo; li < nlows && lows[li].low == v32
                             && !refs_truncated; ++li) {
                            int idx = lows[li].match_idx;
                            FindStrInsnHit hit;
                            if (!findstr_validate_field(er, (size_t)p, 4,
                                                        matches[idx].va, idx,
                                                        vas, nva, &hit))
                                continue;
                            int dup = 0;
                            for (size_t rr = 0; rr < nrefs; ++rr)
                                if (refs[rr].match_idx == idx
                                    && refs[rr].address == hit.va
                                    && refs[rr].kind == hit.kind) { dup = 1; break; }
                            if (!dup)
                                FINDSTR_ADD_REF(idx, hit.va, hit.target,
                                                hit.kind, hit.mn, hit.op);
                        }
                    }
                    uint64_t tgt = (uint64_t)(er->addr + p + 4)
                        + (uint64_t)(int64_t)(int32_t)v32;
                    const FindStrVa *fv = (va_bloom & (1ull << (tgt & 63)))
                        ? find_str_va_lookup(vas, nva, tgt) : NULL;
                    if (fv && !refs_truncated) {
                        int idx = fv->match_idx;
                        FindStrInsnHit hit;
                        if (findstr_validate_field(er, (size_t)p, 4,
                                                   matches[idx].va, idx,
                                                   vas, nva, &hit)) {
                            int dup = 0;
                            for (size_t rr = 0; rr < nrefs; ++rr)
                                if (refs[rr].match_idx == idx
                                    && refs[rr].address == hit.va
                                    && refs[rr].kind == hit.kind) { dup = 1; break; }
                            if (!dup)
                                FINDSTR_ADD_REF(idx, hit.va, hit.target,
                                                hit.kind, hit.mn, hit.op);
                        }
                    }
                    if (p + 8 <= avail) {
                        uint64_t v64 = rex_rd64(base + p);
                        const FindStrVa *fv8 = (va_bloom & (1ull << (v64 & 63)))
                            ? find_str_va_lookup(vas, nva, v64) : NULL;
                        if (fv8 && !refs_truncated) {
                            int idx = fv8->match_idx;
                            FindStrInsnHit hit;
                            if (findstr_validate_field(er, (size_t)p, 8,
                                                       v64, idx, vas, nva,
                                                       &hit)) {
                                int dup = 0;
                                for (size_t rr = 0; rr < nrefs; ++rr)
                                    if (refs[rr].match_idx == idx
                                        && refs[rr].address == hit.va
                                        && refs[rr].kind == hit.kind) { dup = 1; break; }
                                if (!dup)
                                    FINDSTR_ADD_REF(idx, hit.va, hit.target,
                                                    hit.kind, hit.mn, hit.op);
                            }
                        }
                    }
                }
                scanned += avail;
            }
            free(lows);
        }
        free(es);
    }
    /* Data pointers in non-executable file-backed sections. */
    if (nva > 0 && !refs_truncated && G.sec_valid && G.secs) {
        int ptrsz = arch_ptr_bytes();
        uint64_t budget = 32ull * 1024 * 1024;
        uint64_t scanned = 0;
        for (size_t ri = 0; ri < G.shnum && !refs_truncated; ++ri) {
            const RexSec *sc = &G.secs[ri];
            if ((sc->flags & 4) || sc->type == 8 || sc->size < (uint64_t)ptrsz
                || !(sc->flags & 2) || sc->off > G.size
                || sc->size > G.size - sc->off)
                continue;
            uint64_t len = sc->size;
            if (scanned + len > budget) {
                len = budget - scanned;
                ref_scan_limited = 1;
            }
            if (len < (uint64_t)ptrsz)
                break;
            uint64_t rel = 0;
            while (rel < len && ((sc->addr + rel) & (uint64_t)(ptrsz - 1)))
                rel++;
            for (; rel + (uint64_t)ptrsz <= len; rel += (uint64_t)ptrsz) {
                uint64_t val = ptrsz == 8 ? rex_rd64(G.map + sc->off + rel)
                                          : rex_rd32(G.map + sc->off + rel);
                if (!(va_bloom & (1ull << (val & 63))))
                    continue;
                const FindStrVa *fv = find_str_va_lookup(vas, nva, val);
                if (!fv)
                    continue;
                FINDSTR_ADD_REF(fv->match_idx, sc->addr + rel, val, 4,
                                NULL, NULL);
            }
            scanned += len;
            if (scanned >= budget) break;
        }
    }
    #undef FINDSTR_ADD_REF

    buf_lit(out, "{\"schema_version\":1,\"query\":");
    buf_json_str(out, q, qlen);
    buf_lit(out, ",\"items\":[");
    for (size_t i = 0; i < nmatch; ++i) {
        if (i) buf_ch(out, ',');
        const FindStrMatch *m = &matches[i];
        buf_ch(out, '{');
        int f = 1;
        str_emit_row_prefix(out, &m->region, &m->hit, &f);
        buf_hex_field(out, "offset", m->hit.start, &f);
        buf_key(out, "text", &f);
        buf_json_str(out, m->hit.preview, m->hit.preview_len);
        buf_key(out, "references", &f);
        buf_ch(out, '[');
        uint64_t rcount = 0;
        for (size_t ri = 0; ri < nrefs; ++ri) {
            const FindStrRef *rf = &refs[ri];
            if (rf->match_idx != (int)i)
                continue;
            if (rcount) buf_ch(out, ',');
            buf_ch(out, '{');
            int rf_f = 1;
            buf_hex_field(out, "address", rf->address, &rf_f);
            buf_key(out, "kind", &rf_f);
            const char *rk = rf->kind == 1 ? "rip_relative"
                : rf->kind == 2 ? "immediate"
                : rf->kind == 3 ? "absolute_memory" : "data_pointer";
            buf_json_cstr(out, rk, strlen(rk));
            if (rf->kind != 4) {
                buf_hex_field(out, "instruction_address", rf->insn_va, &rf_f);
                buf_key(out, "mnemonic", &rf_f);
                buf_json_cstr(out, rf->mn, strlen(rf->mn));
                buf_key(out, "operands", &rf_f);
                buf_json_cstr(out, rf->op, strlen(rf->op));
                char itext[200];
                int n = snprintf(itext, sizeof itext, "%s%s%s", rf->mn,
                                 rf->op[0] ? " " : "", rf->op);
                if (n < 0) n = 0;
                if ((size_t)n >= sizeof itext) n = (int)sizeof itext - 1;
                buf_key(out, "instruction", &rf_f);
                buf_json_str(out, (const uint8_t *)itext, (size_t)n);
                RexFunc ff;
                if (fast_resolve_func(rf->insn_va, &ff, 1)) {
                    buf_hex_field(out, "function_address", ff.addr, &rf_f);
                    buf_key(out, "function", &rf_f);
                    emit_func_name(out, &ff);
                }
            }
            buf_ch(out, '}');
            rcount++;
        }
        buf_ch(out, ']');
        buf_dec_field(out, "reference_count", rcount, &f);
        buf_ch(out, '}');
    }
    buf_lit(out, "],\"stop_reason\":");
    buf_json_cstr(out, has_more ? "page_limit" : "end", has_more ? 10 : 3);
    if (has_more) {
        buf_lit(out, ",\"next_cursor\":");
        buf_hex_str(out, next_cursor);
    }
    if (refs_truncated) buf_lit(out, ",\"references_truncated\":true");
    if (ref_scan_limited) buf_lit(out, ",\"reference_scan_limited\":true");
    buf_ch(out, '}');
    free(matches);
    free(vas);
    free(refs);
    return AN_OK;
}

/* find_function / lookup_symbol: code, import and data entities */

enum {
    FENT_CODE = 1,
    FENT_IMPORT = 2,
    FENT_DATA = 3,
};

typedef struct {
    uint8_t kind;
    const uint8_t *name;
    size_t name_len;
    uint64_t addr;
    uint64_t end;
    uint64_t size;
    const uint8_t *library;
    size_t library_len;
    const uint8_t *section;
    size_t section_len;
    uint64_t stub;
    uint64_t rva;
    uint32_t ordinal;
    uint32_t hint;
    uint16_t func_source;
    uint8_t binding;
    uint8_t sym_type;
    uint8_t has_addr;
    uint8_t has_stub;
    uint8_t has_ordinal;
    uint8_t has_hint;
    uint8_t imp_source;
    uint8_t symbol;
} FindEntity;

typedef struct {
    FindEntity *items;
    size_t n, cap;
    int truncated;
} FindEntityList;

static void find_entity_add(FindEntityList *l, FindEntity e)
{
    if (l->n >= 131072) { l->truncated = 1; return; }
    if (l->n == l->cap) {
        size_t nc = l->cap ? l->cap * 2 : 256;
        if (nc > 131072) nc = 131072;
        FindEntity *next = realloc(l->items, nc * sizeof *next);
        if (!next) { l->truncated = 1; return; }
        l->items = next;
        l->cap = nc;
    }
    l->items[l->n++] = e;
}

static void collect_find_entities(FindEntityList *l, int kind_filter)
{
    ensure_funcs_loaded();
    ensure_imports_loaded();
    if (kind_filter == 0 || kind_filter == FENT_CODE) {
        for (size_t i = 0; i < G.nfuncs; ++i) {
            const RexFunc *f = &G.funcs[i];
            if (!f->name || !f->name_len)
                continue;
            FindEntity e;
            memset(&e, 0, sizeof e);
            e.kind = FENT_CODE;
            e.name = f->name;
            e.name_len = f->name_len;
            e.addr = f->addr;
            e.end = f->end;
            e.size = f->end > f->addr ? f->end - f->addr : 0;
            e.func_source = f->source;
            e.binding = f->binding;
            e.sym_type = f->sym_type;
            e.has_addr = 1;
            e.symbol = f->name_len > 0;
            find_entity_add(l, e);
        }
    }
    if (kind_filter == 0 || kind_filter == FENT_IMPORT) {
        for (size_t i = 0; i < G.nimport_slots; ++i) {
            const RexImportSlot *s = &G.import_slots[i];
            if (!s->name || !s->name_len)
                continue;
            FindEntity e;
            memset(&e, 0, sizeof e);
            e.kind = FENT_IMPORT;
            e.name = s->name;
            e.name_len = s->name_len;
            e.addr = s->va;
            e.has_addr = s->has_va;
            e.library = s->library;
            e.library_len = s->library_len;
            e.stub = s->stub;
            e.has_stub = s->has_stub;
            e.rva = s->rva;
            e.ordinal = s->ordinal;
            e.hint = s->hint;
            e.has_ordinal = s->has_ordinal;
            e.has_hint = s->has_hint;
            e.imp_source = s->source;
            e.symbol = 1;
            find_entity_add(l, e);
        }
    }
    if (kind_filter == 0 || kind_filter == FENT_DATA) {
        load_sections();
        if (G.sec_valid && G.secs) {
            uint32_t syment = elf_sym_entsize();
            for (size_t si = 0; si < G.shnum; ++si) {
                const RexSec *ss = &G.secs[si];
                if (ss->type != 2 && ss->type != 11)
                    continue;
                if (ss->entsize != syment || ss->off > G.size
                    || ss->size > G.size - ss->off)
                    continue;
                const RexSec *strsec = section_by_index(ss->link);
                if (!strsec || strsec->type != 3 || strsec->off > G.size
                    || strsec->size > G.size - strsec->off)
                    continue;
                uint64_t count = ss->size / syment;
                if (count > 131072) count = 131072;
                const uint8_t *tab = G.map + ss->off;
                const uint8_t *str = G.map + strsec->off;
                for (uint64_t i = 0; i < count; ++i) {
                    const uint8_t *p = tab + i * syment;
                    uint16_t shndx = rex_rd16(p + 6);
                    uint8_t info = p[4];
                    uint8_t ty = info & 15;
                    if (shndx == 0 || ty == 2 || ty == 10 || ty == 3 || ty == 4)
                        continue;
                    const uint8_t *nm = NULL;
                    size_t nl = 0;
                    str_at(str, (size_t)strsec->size, rex_rd32(p), &nm, &nl);
                    if (!nl || nl > 1024)
                        continue;
                    uint64_t eff = symbol_value_va(shndx, elf_sym_value(p));
                    if (!eff)
                        continue;
                    FindEntity e;
                    memset(&e, 0, sizeof e);
                    e.kind = FENT_DATA;
                    e.name = nm;
                    e.name_len = nl;
                    e.addr = eff;
                    e.size = elf_sym_size(p);
                    e.has_addr = 1;
                    e.binding = info >> 4;
                    e.sym_type = ty;
                    const RexSec *ds = section_for_va(eff);
                    if (ds && ds->name_len) {
                        e.section = ds->name;
                        e.section_len = ds->name_len;
                    }
                    e.symbol = 1;
                    find_entity_add(l, e);
                }
            }
        }
        if (G.image_format == IMAGE_FMT_PE || G.image_format == IMAGE_FMT_MACHO) {
            pe_build_exports();
            for (size_t i = 0; i < G.npe_exports; ++i) {
                const RexPeSym *s = &G.pe_exports[i];
                if (!s->name || !s->name_len)
                    continue;
                uint64_t va = s->va;
                if (!va || pe_va_is_exec(va))
                    continue;
                FindEntity e;
                memset(&e, 0, sizeof e);
                e.kind = FENT_DATA;
                e.name = s->name;
                e.name_len = s->name_len;
                e.addr = va;
                e.has_addr = 1;
                e.symbol = 1;
                const RexSec *ds = section_for_va(va);
                if (ds && ds->name_len) {
                    e.section = ds->name;
                    e.section_len = ds->name_len;
                }
                find_entity_add(l, e);
            }
        }
    }
}

__attribute__((noinline)) static int emit_find_function_query(Buf *out, uint64_t cursor, uint64_t limit,
                                    const uint8_t *q, size_t qlen,
                                    int ignore_case, int kind_filter)
{
    if (limit == 0 || limit > 256)
        return AN_ERR_ARGS;
    if (!q || qlen == 0 || qlen > 256)
        return AN_ERR_ARGS;
    if (kind_filter < 0 || kind_filter > 3)
        return AN_ERR_ARGS;
    size_t ne = (size_t)0;
    FindEntityList list;
    memset(&list, 0, sizeof list);
    collect_find_entities(&list, kind_filter);
    ne = list.n;
    buf_lit(out, "{\"schema_version\":1,\"query\":");
    buf_json_str(out, q, qlen);
    buf_lit(out, ",\"ignore_case\":");
    buf_lit(out, ignore_case ? "true" : "false");
    buf_lit(out, ",\"match_order\":\"exact_then_substring\"");
    buf_lit(out, ",\"import_slot_note\":\"import slots are addressable by refs/find_xrefs and callers\"");
    if (list.truncated)
        buf_lit(out, ",\"entities_truncated\":true");
    buf_lit(out, ",\"items\":[");
    uint64_t emitted = 0, logical_row = 0;
    int has_more = 0;
    uint64_t next_cursor = 0;
    for (int pass = 0; pass < 2 && !has_more; ++pass) {
        for (size_t i = 0; i < ne && !has_more; ++i) {
            const FindEntity *e = &list.items[i];
            int exact = e->name_len == qlen
                && imp_name_eq(e->name, e->name_len, q, qlen, ignore_case);
            int match = exact
                || (pass == 1 && !exact
                    && imp_name_contains(e->name, e->name_len, q, qlen,
                                         ignore_case));
            if (pass == 0 && !exact)
                continue;
            if (pass == 1 && (!match || exact))
                continue;
            if (!match)
                continue;
            if (logical_row < cursor) { logical_row++; continue; }
            if (emitted >= limit) {
                has_more = 1;
                next_cursor = logical_row;
                break;
            }
            if (emitted) buf_ch(out, ',');
            buf_ch(out, '{');
            int f = 1;
            buf_key(out, "kind", &f);
            buf_json_cstr(out, e->kind == FENT_CODE ? "code"
                             : e->kind == FENT_IMPORT ? "import" : "data",
                          e->kind == FENT_CODE ? 4
                             : e->kind == FENT_IMPORT ? 6 : 4);
            buf_key(out, "name", &f);
            buf_json_str(out, e->name, e->name_len);
            buf_hex_field(out, "address", e->has_addr ? e->addr : 0, &f);
            if (e->has_addr) {
                buf_hex_field(out, "addr", e->addr, &f);
                buf_hex_field(out, "va", e->addr, &f);
            }
            buf_bool_field(out, "addressable", e->has_addr, &f);
            if (e->kind == FENT_CODE) {
                if (e->end > e->addr) {
                    buf_hex_field(out, "end", e->end, &f);
                    buf_hex_field(out, "size", e->end - e->addr, &f);
                }
                buf_bool_field(out, "symbol", e->symbol, &f);
                emit_sources(out, e->func_source, &f);
            } else if (e->kind == FENT_IMPORT) {
                if (e->library && e->library_len)
                    buf_str_field(out, "library", e->library, e->library_len, &f);
                if (e->has_ordinal)
                    buf_dec_field(out, "ordinal", e->ordinal, &f);
                if (e->has_hint)
                    buf_dec_field(out, "hint", e->hint, &f);
                if (e->has_addr)
                    buf_hex_field(out, "slot", e->addr, &f);
                if (e->rva)
                    buf_hex_field(out, "rva", e->rva, &f);
                if (e->has_stub)
                    buf_hex_field(out, "stub", e->stub, &f);
                buf_key(out, "source", &f);
                const char *src = imp_source_name(e->imp_source);
                buf_json_cstr(out, src, strlen(src));
                buf_bool_field(out, "import_slot", 1, &f);
            } else {
                if (e->size)
                    buf_hex_field(out, "size", e->size, &f);
                if (e->section && e->section_len)
                    buf_str_field(out, "section", e->section, e->section_len, &f);
                buf_bool_field(out, "symbol", e->symbol, &f);
                if (e->sym_type)
                    buf_dec_field(out, "symbol_type", e->sym_type, &f);
                if (e->binding)
                    buf_dec_field(out, "binding", e->binding, &f);
            }
            buf_ch(out, '}');
            emitted++;
            logical_row++;
        }
    }
    buf_lit(out, "],\"stop_reason\":");
    buf_json_cstr(out, has_more ? "page_limit" : "end", has_more ? 10 : 3);
    if (has_more) {
        buf_lit(out, ",\"next_cursor\":");
        buf_hex_str(out, next_cursor);
    }
    buf_ch(out, '}');
    free(list.items);
    return AN_OK;
}
