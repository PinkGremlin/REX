/* Mach-O x86-64 image adapter. Thin little-endian 64-bit images are mapped
   into the same section/VA model as ELF/PE so disassembly, CFG recovery,
   function discovery and decompilation work on macOS binaries. */

static int macho_got_compare(const void *a, const void *b)
{
    const GotRel *x = a, *y = b;
    if (x->got < y->got) return -1;
    if (x->got > y->got) return 1;
    return 0;
}

static int macho_plt_compare(const void *a, const void *b)
{
    const RexPlt *x = a, *y = b;
    if (x->stub < y->stub) return -1;
    if (x->stub > y->stub) return 1;
    return 0;
}

static int macho_section_is_code(uint32_t flags)
{
    return (flags & 0x80000400u) != 0 || (flags & 0xff) == 8;
}

static int macho_section_is_zerofill(uint32_t flags)
{
    unsigned type = flags & 0xff;
    return type == 1 || type == 0x0c || type == 0x12;
}

/* Shared with detect: validate only the layout required for code analysis.
   Optional symbols and function starts are checked separately when loaded. */
static unsigned macho_code_layout(const uint8_t *map, uint64_t size)
{
    if (size < 32 || rex_rd32(map) != 0xfeedfacf
        || rex_rd32(map + 4) != 0x01000007)
        return 0;
    uint32_t ncmds = rex_rd32(map + 16);
    uint64_t end = 32ull + rex_rd32(map + 20);
    if (ncmds > 65536 || end > size)
        return 0;
    unsigned sections = 0;
    int have_code = 0;
    uint64_t pos = 32;
    for (uint32_t i = 0; i < ncmds; ++i) {
        if (end - pos < 8)
            return 0;
        const uint8_t *cp = map + pos;
        uint32_t cmd = rex_rd32(cp), len = rex_rd32(cp + 4);
        if (len < 8 || (len & 7) || len > end - pos)
            return 0;
        if (cmd == 0x19) {
            if (len < 72)
                return 0;
            uint32_t n = rex_rd32(cp + 64);
            if (n > 512 - sections || 72ull + n * 80ull != len)
                return 0;
            sections += n;
            for (uint32_t j = 0; j < n; ++j) {
                const uint8_t *sp = cp + 72 + j * 80u;
                uint64_t addr = rex_rd64(sp + 32), span = rex_rd64(sp + 40);
                uint32_t off = rex_rd32(sp + 48), flags = rex_rd32(sp + 64);
                if (span > UINT64_MAX - addr)
                    return 0;
                if (macho_section_is_zerofill(flags))
                    continue;
                if (span && (!off || off > size || span > size - off))
                    return 0;
                if (span && macho_section_is_code(flags))
                    have_code = 1;
            }
        } else if ((cmd == 0x02 && len < 24) || (cmd == 0x0b && len < 80)
                   || (cmd == 0x26 && len < 16) || (cmd == 0x80000028 && len < 24)) {
            return 0;
        }
        pos += len;
    }
    return have_code && pos == end ? sections : 0;
}

static int macho_uleb(const uint8_t *p, size_t sz, size_t *pos, uint64_t *out)
{
    uint64_t v = 0;
    unsigned shift = 0;
    for (int i = 0; i < 10; ++i) {
        if (*pos >= sz)
            return 0;
        uint8_t b = p[(*pos)++];
        if (shift == 63 && (b & 0xfe))
            return 0;
        v |= (uint64_t)(b & 0x7f) << shift;
        if (!(b & 0x80)) {
            *out = v;
            return 1;
        }
        shift += 7;
    }
    return 0;
}

static const uint8_t *macho_strip_underscore(const uint8_t *nm, size_t *len)
{
    if (nm && *len > 1 && nm[0] == '_') {
        (*len)--;
        return nm + 1;
    }
    return nm;
}

static int macho_try_open_image(const uint8_t *map, uint64_t size)
{
    if (!map || size < 4)
        return 0;
    /* Thin Mach-O magic patterns. Big-endian/32-bit/fat are recognized as
       Mach-O but not opened by the x86-64 engine. */
    int le64 = map[0] == 0xcf && map[1] == 0xfa && map[2] == 0xed && map[3] == 0xfe;
    int other = (map[0] == 0xfe && map[1] == 0xed && map[2] == 0xfa
                 && (map[3] == 0xce || map[3] == 0xcf))
             || (map[0] == 0xce && map[1] == 0xfa && map[2] == 0xed && map[3] == 0xfe)
             || (map[0] == 0xca && map[1] == 0xfe && map[2] == 0xba
                 && (map[3] == 0xbe || map[3] == 0xbf))
             || ((map[0] == 0xbe || map[0] == 0xbf) && map[1] == 0xba
                 && map[2] == 0xfe && map[3] == 0xca);
    if (!le64)
        return other ? AN_ERR_UNSUPPORTED_FORMAT : 0;
    if (size < 32)
        return AN_ERR_FORMAT;
    uint32_t cputype = rex_rd32(map + 4);
    if (cputype != 0x01000007)
        return AN_ERR_UNSUPPORTED_FORMAT;
    unsigned section_count = macho_code_layout(map, size);
    if (!section_count)
        return AN_ERR_FORMAT;
    uint32_t ncmds = rex_rd32(map + 16);
    RexSec *secs = calloc(section_count, sizeof *secs);
    if (!secs)
        return AN_ERR_OOM;
    uint32_t nsecs = 0;
    memset(G.pe_sec_names, 0, sizeof G.pe_sec_names);
    size_t name_cur = 0;
    uint64_t symoff = 0, nsyms = 0, stroff = 0, strsize = 0;
    uint64_t indirect_off = 0, nindirect = 0;
    uint64_t fnstarts_off = 0, fnstarts_size = 0;
    uint64_t text_vm = 0, text_fileoff = 0;
    int have_text = 0;
    uint64_t entryoff = 0;
    int have_entry = 0;
    uint64_t pos = 32;
    for (uint32_t ci = 0; ci < ncmds; ++ci) {
        uint32_t cmd = rex_rd32(map + pos);
        uint32_t cmdsz = rex_rd32(map + pos + 4);
        const uint8_t *cp = map + pos;
        if (cmd == 0x19) {
            uint64_t vmaddr = rex_rd64(cp + 24);
            uint64_t fileoff = rex_rd64(cp + 40);
            uint32_t nsects = rex_rd32(cp + 64);
            if (!have_text && memcmp(cp + 8, "__TEXT\0", 7) == 0) {
                text_vm = vmaddr;
                text_fileoff = fileoff;
                have_text = 1;
            }
            for (uint32_t si = 0; si < nsects; ++si) {
                const uint8_t *sp = cp + 72 + (uint64_t)si * 80;
                uint64_t saddr = rex_rd64(sp + 32);
                uint64_t ssize = rex_rd64(sp + 40);
                uint32_t soff = rex_rd32(sp + 48);
                uint32_t sflags = rex_rd32(sp + 64);
                uint32_t sreserved1 = rex_rd32(sp + 68);
                uint32_t sreserved2 = rex_rd32(sp + 72);
                RexSec *s = &secs[nsecs++];
                size_t nl = 0;
                while (nl < 16 && sp[nl]) nl++;
                if (name_cur + nl + 1 <= sizeof G.pe_sec_names) {
                    char *dst = G.pe_sec_names + name_cur;
                    memcpy(dst, sp, nl);
                    dst[nl] = 0;
                    s->name = (const uint8_t *)dst;
                    s->name_len = nl;
                    name_cur += nl + 1;
                } else {
                    s->name = (const uint8_t *)"";
                }
                int is_zero = macho_section_is_zerofill(sflags);
                s->type = is_zero ? 8 : 1;
                s->flags = 2 | (!is_zero && macho_section_is_code(sflags) ? 4 : 0);
                s->addr = saddr;
                s->off = is_zero ? 0 : soff;
                s->size = ssize;
                s->link = sflags & 0xff; /* Mach-O section type, not an ELF link. */
                s->info = sreserved1;
                s->entsize = sreserved2;
                uint32_t align = rex_rd32(sp + 52);
                s->addralign = align < 64 ? 1ull << align : 0;
            }
        } else if (cmd == 0x02 && cmdsz >= 24) {
            symoff = rex_rd32(cp + 8);
            nsyms = rex_rd32(cp + 12);
            stroff = rex_rd32(cp + 16);
            strsize = rex_rd32(cp + 20);
        } else if (cmd == 0x0b) {
            indirect_off = rex_rd32(cp + 56);
            nindirect = rex_rd32(cp + 60);
        } else if (cmd == 0x26 && cmdsz >= 16) {
            fnstarts_off = rex_rd32(cp + 8);
            fnstarts_size = rex_rd32(cp + 12);
        } else if (cmd == 0x80000028 && cmdsz >= 24) {
            entryoff = rex_rd64(cp + 8);
            have_entry = 1;
        }
        pos += cmdsz;
    }
    G.secs = secs;
    G.sec_loaded = 1;
    G.sec_valid = 1;
    G.shnum = nsecs;
    G.e_shnum = (uint16_t)nsecs;
    G.e_type = 2;
    G.e_machine = 62;
    G.elf_class = 2;
    G.arch = REX_ARCH_X86_64;
    G.e_entry = 0;
    G.e_phnum = 0;
    G.phnum = 0;
    G.pe_image_base = have_text ? text_vm : 0;
    G.exec_range_count = 0;
    for (uint32_t i = 0; i < nsecs; ++i) {
        const RexSec *s = &G.secs[i];
        if (!(s->flags & 4) || s->type == 8 || s->size == 0)
            continue;
        if (have_entry && have_text && text_vm <= UINT64_MAX - entryoff
            && text_fileoff <= UINT64_MAX - entryoff) {
            uint64_t off = text_fileoff + entryoff;
            uint64_t va = text_vm + entryoff;
            if (off >= s->off && off - s->off < s->size
                && va == s->addr + (off - s->off))
                G.e_entry = va;
        }
        if (G.exec_range_count == 32)
            G.exec_range_count = -1; /* Fall back to the full section table. */
        if (G.exec_range_count >= 0) {
            G.exec_ranges[G.exec_range_count].addr = s->addr;
            G.exec_ranges[G.exec_range_count].size = s->size;
            G.exec_range_count++;
        }
    }
    /* Symbol table -> exec-symbol table (reuses G.pe_exports storage). */
    size_t sym_cap = 0, sym_n = 0;
    RexPeSym *syms = NULL;
    const uint8_t *indirect = NULL;
    if (symoff && nsyms && symoff + nsyms * 16 <= size
        && stroff <= size && strsize <= size - stroff && nsyms <= 1000000
        && strsize <= (64ull << 20)) {
        if (indirect_off && nindirect && indirect_off + nindirect * 4 <= size
            && nindirect <= 2000000)
            indirect = map + indirect_off;
        const uint8_t *symtab = map + symoff;
        const uint8_t *strtab = map + stroff;
        for (uint64_t i = 0; i < nsyms; ++i) {
            const uint8_t *np = symtab + i * 16;
            uint32_t strx = rex_rd32(np);
            uint8_t ntype = np[4], sect = np[5];
            uint64_t nval = rex_rd64(np + 8);
            if (strx >= strsize || (ntype & 0xee) != 0x0e || !sect || sect > nsecs)
                continue;
            const RexSec *s = &secs[sect - 1];
            if (!(s->flags & 4) || nval < s->addr || nval - s->addr >= s->size)
                continue;
            const uint8_t *raw = strtab + strx;
            size_t maxl = strsize - strx;
            size_t nl = 0;
            while (nl < maxl && raw[nl] && nl < 1024) nl++;
            if (!nl)
                continue;
            const uint8_t *dsp = raw;
            size_t dlen = nl;
            if (!(ntype & 0x01)) {
                /* Keep named local functions only when they look like C
                   symbols (leading underscore); skip assembler labels. */
                if (raw[0] != '_')
                    continue;
            }
            dsp = macho_strip_underscore(dsp, &dlen);
            if (sym_n == sym_cap) {
                size_t nc = sym_cap ? sym_cap * 2 : 128;
                if (nc > 200000) break;
                RexPeSym *next = realloc(syms, nc * sizeof *next);
                if (!next) break;
                syms = next;
                sym_cap = nc;
            }
            syms[sym_n++] = (RexPeSym){ .va = nval, .name = dsp, .name_len = dlen };
        }
        /* Resolve import pointers and stubs through the indirect symbol table. */
        uint64_t indirect_budget = 65536;
        for (uint32_t si = 0; si < nsecs && indirect && indirect_budget; ++si) {
            RexSec *s = &G.secs[si];
            uint32_t reserved1 = s->info;
            int is_stub = s->link == 8;
            int is_ptr = s->link == 6 || s->link == 7;
            if (!is_stub && !is_ptr)
                continue;
            uint64_t stride = is_stub ? s->entsize : 8;
            if (stride < 6 || s->size == 0 || reserved1 >= nindirect)
                continue;
            uint64_t count = s->size / stride;
            if (count > nindirect - reserved1) count = nindirect - reserved1;
            if (count > indirect_budget) count = indirect_budget;
            indirect_budget -= count;
            for (uint64_t j = 0; j < count; ++j) {
                uint32_t sidx = rex_rd32(indirect + (reserved1 + j) * 4);
                if (sidx >= nsyms)
                    continue;
                const uint8_t *np = symtab + (uint64_t)sidx * 16;
                uint32_t strx = rex_rd32(np);
                if (strx >= strsize)
                    continue;
                const uint8_t *raw = strtab + strx;
                size_t maxl = strsize - strx;
                size_t nl = 0;
                while (nl < maxl && raw[nl] && nl < 1024) nl++;
                if (!nl)
                    continue;
                const uint8_t *dsp = macho_strip_underscore(raw, &nl);
                uint64_t va = s->addr + j * stride;
                if (is_stub) {
                    uint64_t off = 0, avail = 0;
                    if (!va_to_file(va, &off, &avail) || avail < 6)
                        continue;
                    const uint8_t *bp = G.map + off;
                    uint64_t got = 0;
                    if (bp[0] == 0xff && bp[1] == 0x25) {
                        int32_t disp = (int32_t)rex_rd32(bp + 2);
                        got = va + 6 + (uint64_t)(int64_t)disp;
                    }
                    if (G.nplts == G.capplts) {
                        size_t nc = G.capplts ? G.capplts * 2 : 64;
                        RexPlt *next = realloc(G.plts, nc * sizeof *next);
                        if (!next) break;
                        G.plts = next;
                        G.capplts = nc;
                    }
                    G.plts[G.nplts++] = (RexPlt){
                        .stub = va, .got = got, .name = dsp, .name_len = nl,
                        .end = va + stride,
                    };
                } else {
                    if (G.ngots == G.capgots) {
                        size_t nc = G.capgots ? G.capgots * 2 : 64;
                        GotRel *next = realloc(G.gots, nc * sizeof *next);
                        if (!next) break;
                        G.gots = next;
                        G.capgots = nc;
                    }
                    G.gots[G.ngots++] = (GotRel){ .got = va, .name = dsp, .name_len = nl };
                }
            }
        }
    }
    if (sym_n > 1)
        qsort(syms, sym_n, sizeof *syms, pe_export_compare);
    G.pe_exports = syms;
    G.npe_exports = sym_n;
    G.cappe_exports = sym_cap;
    G.pe_exports_loaded = 1;
    if (G.nplts > 1)
        qsort(G.plts, G.nplts, sizeof *G.plts, macho_plt_compare);
    G.plts_loaded = 1;
    if (G.ngots > 1)
        qsort(G.gots, G.ngots, sizeof *G.gots, macho_got_compare);
    G.gots_loaded = 1;
    /* LC_FUNCTION_STARTS: ULEB128 deltas from the __TEXT vmaddr. */
    if (have_text && fnstarts_off && fnstarts_size && fnstarts_off + fnstarts_size <= size
        && fnstarts_size <= (8u << 20)) {
        const uint8_t *p = map + fnstarts_off;
        size_t fsz = (size_t)fnstarts_size;
        size_t fp = 0;
        uint64_t cur = text_vm;
        size_t cap = 64, n = 0;
        uint64_t *starts = malloc(cap * sizeof *starts);
        while (starts && fp < fsz) {
            uint64_t delta = 0;
            if (!macho_uleb(p, fsz, &fp, &delta))
                break;
            if (delta == 0)
                break;
            if (cur > UINT64_MAX - delta)
                break;
            cur += delta;
            if (n == cap) {
                if (cap >= 262144) break;
                size_t nc = cap * 2;
                uint64_t *next = realloc(starts, nc * sizeof *next);
                if (!next) break;
                starts = next;
                cap = nc;
            }
            starts[n++] = cur;
        }
        G.macho_func_starts = starts;
        G.nmacho_func_starts = starts ? n : 0;
        G.capmacho_func_starts = starts ? cap : 0;
    }
    G.image_format = IMAGE_FMT_MACHO;
    memset(G.pe_data_dir, 0, sizeof G.pe_data_dir);
    G.pe_ndirs = 0;
    return 1;
}
