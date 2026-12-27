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

static int emit_search_query(Buf *out, uint64_t mode, uint64_t cursor, uint64_t limit,
                             const uint8_t *query, size_t query_len)
{
    if (limit == 0 || limit > 256)
        return AN_ERR_ARGS;
    if (!query || query_len == 0 || query_len > 256)
        return AN_ERR_ARGS;
    if (mode == 0 || mode == 2) {
        uint8_t pattern[128];
        const uint8_t *pat = query;
        size_t plen = query_len;
        if (mode == 2) {
            if (!parse_hex_pattern(query, query_len, pattern, sizeof pattern, &plen))
                return AN_ERR_ARGS;
            pat = pattern;
        }
        if (cursor > G.size)
            return AN_ERR_CURSOR;
        buf_lit(out, "{\"schema_version\":1,\"mode\":\"");
        buf_lit(out, mode == 0 ? "string" : "bytes");
        buf_lit(out, "\",\"items\":[");
        uint64_t rows = 0;
        uint64_t pos = cursor;
        uint64_t next = 0;
        int more = 0;
        while (pos <= G.size && G.size - pos >= plen) {
            const uint8_t *hit = memmem(G.map + pos, (size_t)(G.size - pos), pat, plen);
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
