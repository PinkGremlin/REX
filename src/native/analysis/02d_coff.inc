/* COFF object support: metadata reader, synthetic image mapping, symbols and
   relocation-aware direct call targets for x86/x64 .obj files. */

static int fmt_open_map(const uint8_t *path, size_t path_len,
                        const uint8_t **map_out, size_t *sz_out);
static void fmt_close_map(const uint8_t *map, size_t sz);

typedef struct {
    const uint8_t *map;
    size_t sz;
    uint16_t machine, nsecs, optsz, chars;
    uint32_t timestamp, symptr, nsyms;
    uint64_t secoff, strtab, strsz;
    int valid;
} CoffInfo;

static const char *coff_machine_name(uint16_t m)
{
    switch (m) {
    case 0x14c: return "i386";
    case 0x8664: return "x86-64";
    case 0x1c0: return "arm";
    case 0x1c4: return "armnt";
    case 0xaa64: return "aarch64";
    case 0x5032: return "riscv32";
    case 0x5064: return "riscv64";
    default: return "unknown";
    }
}

static int coff_open(const uint8_t *map, size_t sz, CoffInfo *c)
{
    memset(c, 0, sizeof *c);
    if (!map || sz < 20) return 0;
    if (map[0] == 'M' && map[1] == 'Z') return 0;
    uint16_t machine = rex_rd16(map);
    uint16_t nsecs = rex_rd16(map + 2);
    uint16_t optsz = rex_rd16(map + 16);
    if (nsecs == 0 || nsecs > 512) return 0;
    if (machine != 0x14c && machine != 0x8664 && machine != 0x1c0
        && machine != 0x1c4 && machine != 0xaa64 && machine != 0x5032
        && machine != 0x5064) return 0;
    uint64_t secoff = 20ull + optsz;
    if (secoff > sz || (uint64_t)nsecs * 40 > sz - secoff) return 0;
    uint32_t symptr = rex_rd32(map + 8);
    uint32_t nsyms = rex_rd32(map + 12);
    uint64_t strtab = 0, strsz = 0;
    if (symptr) {
        if ((uint64_t)symptr > sz || (uint64_t)nsyms * 18 > sz - symptr)
            return 0;
        strtab = (uint64_t)symptr + (uint64_t)nsyms * 18;
        if (strtab + 4 <= sz)
            strsz = rex_rd32(map + strtab);
    }
    c->map = map; c->sz = sz; c->machine = machine; c->nsecs = nsecs;
    c->optsz = optsz; c->chars = rex_rd16(map + 18);
    c->timestamp = rex_rd32(map + 4);
    c->symptr = symptr; c->nsyms = nsyms;
    c->secoff = secoff; c->strtab = strtab; c->strsz = strsz;
    c->valid = 1;
    return 1;
}

static int coff_sec_name(const CoffInfo *c, uint32_t idx,
                         const uint8_t **nm, size_t *nl, char *tmp, size_t tmpsz)
{
    if (idx >= c->nsecs) return 0;
    const uint8_t *sh = c->map + c->secoff + (uint64_t)idx * 40;
    size_t l = 0;
    while (l < 8 && sh[l]) l++;
    if (l && sh[0] == '/' && l > 1) {
        uint32_t off = 0;
        for (size_t i = 1; i < l; ++i) {
            if (sh[i] < '0' || sh[i] > '9') { off = 0; break; }
            off = off * 10 + (uint32_t)(sh[i] - '0');
        }
        if (off >= 4 && c->strtab && off < c->strsz) {
            size_t p = (size_t)c->strtab + off;
            size_t n = 0;
            while (p + n < c->sz && c->map[p + n] && n + 1 < tmpsz) n++;
            memcpy(tmp, c->map + p, n); tmp[n] = 0;
            *nm = (const uint8_t *)tmp; *nl = n;
            return 1;
        }
    }
    size_t n = l < tmpsz - 1 ? l : tmpsz - 1;
    memcpy(tmp, sh, n); tmp[n] = 0;
    *nm = (const uint8_t *)tmp; *nl = n;
    return 1;
}

static int coff_sym_entry(const CoffInfo *c, uint32_t idx, const uint8_t **sym)
{
    if (!c->symptr || idx >= c->nsyms) return 0;
    *sym = c->map + c->symptr + (uint64_t)idx * 18;
    return 1;
}

static int coff_sym_name(const CoffInfo *c, const uint8_t *sym,
                         const uint8_t **nm, size_t *nl, char *tmp, size_t tmpsz)
{
    if (rex_rd32(sym) == 0) {
        uint32_t off = rex_rd32(sym + 4);
        if (c->strtab && off >= 4 && off < c->strsz) {
            size_t p = (size_t)c->strtab + off;
            if (p < c->sz) {
                size_t n = 0;
                while (p + n < c->sz && c->map[p + n] && n < 512) n++;
                *nm = c->map + p; *nl = n;
                return 1;
            }
        }
    }
    size_t l = 0;
    while (l < 8 && sym[l]) l++;
    size_t n = l < tmpsz - 1 ? l : tmpsz - 1;
    memcpy(tmp, sym, n); tmp[n] = 0;
    *nm = (const uint8_t *)tmp; *nl = n;
    return 1;
}

static int coff_sym_va(const CoffInfo *c, uint32_t idx, uint64_t *va,
                       uint16_t *sec_out, uint32_t *value_out)
{
    const uint8_t *sym = NULL;
    if (!coff_sym_entry(c, idx, &sym)) return 0;
    int16_t secnum = (int16_t)rex_rd16(sym + 12);
    uint32_t val = rex_rd32(sym + 8);
    if (sec_out) *sec_out = (uint16_t)(secnum > 0 ? secnum : 0);
    if (value_out) *value_out = val;
    if (secnum <= 0 || secnum > (int16_t)c->nsecs) return 0;
    uint64_t base = 0;
    if (G.image_format == IMAGE_FMT_PE && G.coff_object && (uint16_t)secnum <= G.shnum
        && G.secs)
        base = G.secs[secnum - 1].addr;
    else {
        uint64_t cur = 0x10000000ull;
        for (int s = 1; s < secnum; ++s) {
            const uint8_t *sh = c->map + c->secoff + (uint64_t)(s - 1) * 40;
            uint32_t raw = rex_rd32(sh + 16), vs = rex_rd32(sh + 8);
            uint64_t span = raw > vs ? raw : vs;
            if (!span) span = 16;
            cur = (cur + 15) & ~(uint64_t)15;
            cur += span;
        }
        const uint8_t *sh = c->map + c->secoff + (uint64_t)(secnum - 1) * 40;
        uint32_t raw = rex_rd32(sh + 16), vs = rex_rd32(sh + 8);
        uint64_t span = raw > vs ? raw : vs;
        cur = (cur + 15) & ~(uint64_t)15;
        (void)span;
        base = cur;
    }
    if (va) *va = base + val;
    return 1;
}

static void coff_arena_reset(void)
{
    free(G.coff_arena);
    G.coff_arena = NULL;
    G.coff_arena_len = 0;
    G.coff_arena_cap = 0;
}

static const uint8_t *coff_arena_put(const uint8_t *s, size_t n)
{
    if (!s || !n) return NULL;
    if (G.coff_arena_len + n + 1 > G.coff_arena_cap) {
        size_t nc = G.coff_arena_cap ? G.coff_arena_cap * 2 : 4096;
        while (nc < G.coff_arena_len + n + 1) nc *= 2;
        if (nc > (8u << 20)) return NULL;
        char *next = realloc(G.coff_arena, nc);
        if (!next) return NULL;
        G.coff_arena = next;
        G.coff_arena_cap = nc;
    }
    char *dst = G.coff_arena + G.coff_arena_len;
    memcpy(dst, s, n);
    dst[n] = 0;
    G.coff_arena_len += n + 1;
    return (const uint8_t *)dst;
}

static void coff_build_symbols(void)
{
    CoffInfo c;
    if (!G.coff_object || !coff_open(G.map, (size_t)G.size, &c))
        return;
    G.npe_exports = 0;
    if (!c.symptr || !c.nsyms) return;
    size_t cap = c.nsyms < 65536 ? c.nsyms : 65536;
    RexPeSym *tab = calloc(cap ? cap : 1, sizeof *tab);
    if (!tab) return;
    size_t n = 0;
    for (uint32_t i = 0; i < c.nsyms && n < cap; ) {
        const uint8_t *sym = c.map + c.symptr + (uint64_t)i * 18;
        uint8_t aux = sym[17];
        uint8_t cls = sym[16];
        uint16_t ty = rex_rd16(sym + 14);
        int16_t secnum = (int16_t)rex_rd16(sym + 12);
        uint32_t val = rex_rd32(sym + 8);
        if (secnum > 0 && secnum <= (int16_t)c.nsecs
            && (uint16_t)secnum <= G.shnum && G.secs
            && (G.secs[secnum - 1].flags & 4)
            && cls != 3 && cls != 103
            && ((ty & 0x20) || cls == 2)) {
            const uint8_t *nm = NULL;
            size_t nl = 0;
            char tmp[16];
            if (coff_sym_name(&c, sym, &nm, &nl, tmp, sizeof tmp) && nm && nl) {
                const uint8_t *owned = coff_arena_put(nm, nl);
                if (owned) {
                    tab[n].va = G.secs[secnum - 1].addr + val;
                    tab[n].name = owned;
                    tab[n].name_len = nl;
                    n++;
                }
            }
        }
        i += 1u + aux;
    }
    if (!n) { free(tab); return; }
    qsort(tab, n, sizeof *tab, pe_export_compare);
    size_t unique = 0;
    for (size_t i = 0; i < n; ++i) {
        if (unique && tab[unique - 1].va == tab[i].va) continue;
        tab[unique++] = tab[i];
    }
    G.pe_exports = tab;
    G.npe_exports = unique;
    G.cappe_exports = cap;
}

static int coff_try_open_image(const uint8_t *map, uint64_t size)
{
    CoffInfo c;
    if (!map || size > SIZE_MAX || !coff_open(map, (size_t)size, &c))
        return 0;
    if (c.optsz != 0) return 0;
    if (c.machine != 0x14c && c.machine != 0x8664) return 0;
    RexSec *secs = calloc(c.nsecs, sizeof *secs);
    if (!secs) return AN_ERR_OOM;
    memset(G.pe_sec_names, 0, sizeof G.pe_sec_names);
    size_t name_cursor = 0;
    uint64_t next = 0x10000000ull;
    int er = 0;
    uint64_t span_end = next;
    for (uint16_t i = 0; i < c.nsecs; ++i) {
        const uint8_t *sh = map + c.secoff + (uint64_t)i * 40;
        uint32_t vsize = rex_rd32(sh + 8);
        uint32_t rawsz = rex_rd32(sh + 16);
        uint32_t rawoff = rex_rd32(sh + 20);
        uint32_t chars = rex_rd32(sh + 36);
        if (rawsz && (rawoff > size || rawsz > size - rawoff)) {
            free(secs);
            return AN_ERR_FORMAT;
        }
        next = (next + 15) & ~(uint64_t)15;
        RexSec *s = &secs[i];
        char ntmp[256];
        const uint8_t *nm = NULL;
        size_t nl = 0;
        if (coff_sec_name(&c, i, &nm, &nl, ntmp, sizeof ntmp)
            && name_cursor + nl + 1 < sizeof G.pe_sec_names) {
            char *dst = G.pe_sec_names + name_cursor;
            memcpy(dst, nm, nl); dst[nl] = 0;
            s->name = (const uint8_t *)dst; s->name_len = nl;
            name_cursor += nl + 1;
        } else {
            s->name = (const uint8_t *)""; s->name_len = 0;
        }
        s->name_off = 0;
        s->type = rawsz ? 1 : 8;
        int exec = (chars & 0x20000000u) || (chars & 0x00000020u);
        s->flags = (rawsz ? 2 : 0) | (exec ? 4 : 0)
                 | (chars & 0x80000000u ? 1 : 0);
        s->addr = next;
        s->off = rawsz ? rawoff : 0;
        s->size = rawsz;
        s->link = 0;
        s->info = 0;
        s->addralign = 16;
        s->entsize = 0;
        if (exec && rawsz && er < 32) {
            G.exec_ranges[er].addr = s->addr;
            G.exec_ranges[er].size = s->size;
            er++;
        }
        uint64_t span = rawsz > vsize ? rawsz : vsize;
        if (!span) span = 16;
        next += span;
        if (next > span_end) span_end = next;
    }
    free(G.pe_exports);
    G.pe_exports = NULL;
    G.npe_exports = 0;
    G.cappe_exports = 0;
    G.pe_exports_loaded = 0;
    free(G.gots);
    G.gots = NULL;
    G.ngots = 0;
    G.capgots = 0;
    G.gots_loaded = 0;
    coff_arena_reset();
    G.secs = secs;
    G.sec_loaded = 1;
    G.sec_valid = 1;
    G.shnum = c.nsecs;
    G.e_shnum = c.nsecs;
    G.e_type = 0;
    G.e_machine = c.machine;
    G.elf_class = c.machine == 0x8664 ? 2 : 1;
    G.arch = c.machine == 0x8664 ? REX_ARCH_X86_64 : REX_ARCH_X86_32;
    G.e_entry = 0;
    G.e_phnum = 0;
    G.phnum = 0;
    G.exec_range_count = er;
    G.pe_image_base = 0;
    G.pe_image_size = span_end - 0x10000000ull;
    G.pe_ndirs = 0;
    memset(G.pe_data_dir, 0, sizeof G.pe_data_dir);
    G.coff_object = 1;
    G.coff_secoff = c.secoff;
    G.coff_symoff = c.symptr;
    G.coff_nsyms = c.nsyms;
    return 1;
}

static int coff_reloc_target(uint64_t insn_va, uint64_t field_va, uint64_t *out)
{
    if (!G.coff_object || !G.secs || !G.sec_valid) return 0;
    CoffInfo c;
    if (!coff_open(G.map, (size_t)G.size, &c)) return 0;
    int sec_idx = -1;
    for (uint16_t i = 0; i < G.shnum; ++i) {
        const RexSec *s = &G.secs[i];
        if (s->size && insn_va >= s->addr && insn_va - s->addr < s->size
            && field_va >= s->addr && field_va - s->addr < s->size) {
            sec_idx = i;
            break;
        }
    }
    if (sec_idx < 0) return 0;
    const uint8_t *sh = c.map + c.secoff + (uint64_t)sec_idx * 40;
    uint32_t reloff = rex_rd32(sh + 24);
    uint16_t nrel = rex_rd16(sh + 32);
    if (!reloff || !nrel || reloff > c.sz) return 0;
    uint64_t field_rel = field_va - G.secs[sec_idx].addr;
    for (uint16_t k = 0; k < nrel; ++k) {
        uint64_t ro = (uint64_t)reloff + (uint64_t)k * 10;
        if (ro + 10 > c.sz) break;
        const uint8_t *rp = c.map + ro;
        uint32_t va = rex_rd32(rp);
        if (va != field_rel) continue;
        uint32_t symidx = rex_rd32(rp + 4);
        uint16_t rtype = rex_rd16(rp + 8);
        int rel32 = (c.machine == 0x8664 && rtype >= 4 && rtype <= 9)
                 || (c.machine == 0x14c && rtype == 0x14);
        if (!rel32) return 0;
        uint64_t tgt = 0;
        if (!coff_sym_va(&c, symidx, &tgt, NULL, NULL)) return 0;
        if (!tgt) return 0;
        *out = tgt;
        return 1;
    }
    return 0;
}

static const char *coff_reloc_name(uint16_t machine, uint16_t type)
{
    if (machine == 0x8664) {
        switch (type) {
        case 0: return "ABS"; case 1: return "ADDR64"; case 2: return "ADDR32";
        case 3: return "ADDR32NB"; case 4: return "REL32"; case 5: return "REL32_1";
        case 6: return "REL32_2"; case 7: return "REL32_3"; case 8: return "REL32_4";
        case 9: return "REL32_5"; case 10: return "SECTION"; case 11: return "SECREL";
        default: return "other";
        }
    }
    if (machine == 0x14c) {
        switch (type) {
        case 1: return "DIR16"; case 2: return "REL16"; case 6: return "DIR32";
        case 7: return "DIR32NB"; case 10: return "SECTION"; case 11: return "SECREL";
        case 12: return "TOKEN"; case 13: return "SECREL7"; case 20: return "REL32";
        default: return "other";
        }
    }
    return "other";
}

static int emit_coff_query(Buf *out, const uint8_t *path, size_t path_len,
                           uint64_t cursor, uint64_t limit)
{
    if (limit == 0) limit = 64;
    if (limit > 512) limit = 512;
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    CoffInfo c;
    if (!coff_open(map, sz, &c)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_hex_field(out, "size", sz, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, "COFF", 4);
    buf_key(out, "machine_name", &f);
    const char *mn = coff_machine_name(c.machine);
    buf_json_cstr(out, mn, strlen(mn));
    buf_dec_field(out, "machine", c.machine, &f);
    buf_dec_field(out, "bits", c.machine == 0x8664 || c.machine == 0xaa64 ? 64 : 32, &f);
    buf_hex_field(out, "timestamp", c.timestamp, &f);
    buf_dec_field(out, "sections_total", c.nsecs, &f);
    buf_key(out, "section_items", &f);
    buf_ch(out, '[');
    uint64_t reloc_total = 0;
    for (uint16_t i = 0; i < c.nsecs; ++i) {
        const uint8_t *sh = map + c.secoff + (uint64_t)i * 40;
        char ntmp[256];
        const uint8_t *nm = NULL;
        size_t nl = 0;
        coff_sec_name(&c, i, &nm, &nl, ntmp, sizeof ntmp);
        uint32_t vsize = rex_rd32(sh + 8), rawsz = rex_rd32(sh + 16);
        uint32_t rawoff = rex_rd32(sh + 20), chars = rex_rd32(sh + 36);
        uint16_t nrel = rex_rd16(sh + 32);
        reloc_total += nrel;
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int xf = 1;
        buf_dec_field(out, "index", i, &xf);
        buf_str_field(out, "name", nm ? nm : (const uint8_t *)"", nl, &xf);
        buf_hex_field(out, "virtual_size", vsize, &xf);
        buf_hex_field(out, "raw_size", rawsz, &xf);
        buf_hex_field(out, "raw_offset", rawoff, &xf);
        buf_hex_field(out, "characteristics", chars, &xf);
        buf_dec_field(out, "relocations", nrel, &xf);
        buf_hex_field(out, "relocation_offset", rex_rd32(sh + 24), &xf);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');

    /* Symbols (excluding auxiliary records), paginated by symbol ordinal. */
    uint64_t rows = 0;
    for (uint32_t i = 0; i < c.nsyms; ) {
        if (i >= UINT32_MAX) break;
        const uint8_t *sym = map + c.symptr + (uint64_t)i * 18;
        uint8_t aux = sym[17];
        rows++;
        i += 1u + aux;
        if (rows > 1000000) break;
    }
    buf_dec_field(out, "symbols_total", rows, &f);
    buf_key(out, "symbol_items", &f);
    buf_ch(out, '[');
    uint64_t row = 0, emitted = 0, next = 0;
    int more = 0, first = 1;
    for (uint32_t i = 0; i < c.nsyms; ) {
        const uint8_t *sym = map + c.symptr + (uint64_t)i * 18;
        uint8_t aux = sym[17];
        uint64_t ridx = row++;
        if (ridx >= cursor) {
            if (emitted >= limit) { more = 1; next = ridx; break; }
            if (emitted) buf_ch(out, ',');
            const uint8_t *nm = NULL;
            size_t nl = 0;
            char ntmp[16];
            coff_sym_name(&c, sym, &nm, &nl, ntmp, sizeof ntmp);
            int16_t secnum = (int16_t)rex_rd16(sym + 12);
            uint32_t val = rex_rd32(sym + 8);
            uint16_t ty = rex_rd16(sym + 14);
            uint8_t cls = sym[16];
            buf_ch(out, '{');
            int xf = 1;
            buf_dec_field(out, "index", i, &xf);
            buf_dec_field(out, "ordinal", ridx, &xf);
            buf_str_field(out, "name", nm ? nm : (const uint8_t *)"", nl, &xf);
            buf_hex_field(out, "value", val, &xf);
            buf_dec_field(out, "section", secnum > 0 ? (uint64_t)secnum : 0, &xf);
            if (secnum > 0 && secnum <= (int16_t)c.nsecs) {
                char stmp[256];
                const uint8_t *sn = NULL;
                size_t sl = 0;
                coff_sec_name(&c, (uint32_t)secnum - 1, &sn, &sl, stmp, sizeof stmp);
                buf_str_field(out, "section_name", sn ? sn : (const uint8_t *)"", sl, &xf);
            }
            buf_hex_field(out, "type", ty, &xf);
            buf_dec_field(out, "storage_class", cls, &xf);
            buf_bool_field(out, "function", (ty & 0x20) != 0, &xf);
            buf_ch(out, '}');
            (void)first;
            emitted++;
        }
        i += 1u + aux;
    }
    buf_ch(out, ']');
    buf_dec_field(out, "symbols_offset", cursor, &f);
    buf_dec_field(out, "symbols_emitted", emitted, &f);
    if (more) buf_dec_field(out, "next_cursor", next, &f);
    buf_dec_field(out, "relocations_total", reloc_total, &f);

    buf_key(out, "relocation_items", &f);
    buf_ch(out, '[');
    uint64_t rem = limit < 256 ? limit : 256, em = 0;
    int rfirst = 1, rtrunc = 0;
    for (uint16_t i = 0; i < c.nsecs && em < rem; ++i) {
        const uint8_t *sh = map + c.secoff + (uint64_t)i * 40;
        uint32_t reloff = rex_rd32(sh + 24);
        uint16_t nrel = rex_rd16(sh + 32);
        if (!reloff || !nrel || reloff > sz) continue;
        for (uint16_t k = 0; k < nrel; ++k) {
            uint64_t ro = (uint64_t)reloff + (uint64_t)k * 10;
            if (ro + 10 > sz) break;
            if (em >= rem) { rtrunc = 1; break; }
            const uint8_t *rp = map + ro;
            uint32_t symidx = rex_rd32(rp + 4);
            uint16_t rtype = rex_rd16(rp + 8);
            const uint8_t *sn = NULL;
            size_t sl = 0;
            char stmp[16];
            if (coff_sym_entry(&c, symidx, &sn))
                coff_sym_name(&c, sn, &sn, &sl, stmp, sizeof stmp);
            else sn = (const uint8_t *)"";
            if (!rfirst) buf_ch(out, ',');
            rfirst = 0;
            em++;
            buf_ch(out, '{');
            int xf = 1;
            buf_dec_field(out, "section", i, &xf);
            buf_hex_field(out, "offset", rex_rd32(rp), &xf);
            buf_dec_field(out, "symbol_index", symidx, &xf);
            buf_str_field(out, "symbol", sn ? sn : (const uint8_t *)"", sl, &xf);
            buf_dec_field(out, "type", rtype, &xf);
            buf_str_field(out, "type_name",
                          (const uint8_t *)coff_reloc_name(c.machine, rtype),
                          strlen(coff_reloc_name(c.machine, rtype)), &xf);
            buf_ch(out, '}');
        }
    }
    buf_ch(out, ']');
    buf_bool_field(out, "relocations_truncated", rtrunc || reloc_total > em, &f);
    buf_key(out, "stop_reason", &f);
    buf_json_cstr(out, more ? "page_limit" : "end", more ? 10 : 3);
    buf_ch(out, '}');
    fmt_close_map(map, sz);
    return AN_OK;
}
