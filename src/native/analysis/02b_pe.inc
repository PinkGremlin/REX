/* PE/COFF x86-64 image adapter.
   Parses PE32+ headers/sections into the same RexSec/exec-range model used by
   the x86-64 ELF fast paths so bounded mapping, disassembly, CFG recovery and
   decompilation work on Windows executables without a second engine. Relative
   virtual addresses (RVAs) are converted to image VAs with ImageBase. */

enum {
    PE_DIR_EXPORT = 0,
    PE_DIR_IMPORT = 1,
    PE_DIR_RESOURCE = 2,
    PE_DIR_EXCEPTION = 3,
    PE_DIR_SECURITY = 4,
    PE_DIR_BASERELOC = 5,
    PE_DIR_DEBUG = 6,
    PE_DIR_TLS = 9,
    PE_DIR_IAT = 12,
    PE_DIR_DELAY_IMPORT = 13,
};

static int pe_rva_to_file(uint32_t rva, uint64_t *off_out, uint64_t *avail_out)
{
    if (G.image_format != IMAGE_FMT_PE || !G.sec_valid || !G.secs)
        return 0;
    for (size_t i = 0; i < G.shnum; ++i) {
        const RexSec *s = &G.secs[i];
        if (s->addr < G.pe_image_base)
            continue;
        uint64_t srva = s->addr - G.pe_image_base;
        if ((uint64_t)rva < srva || (uint64_t)rva - srva >= s->size)
            continue;
        if (s->off > G.size || s->size > G.size - s->off)
            return 0;
        uint64_t rel = (uint64_t)rva - srva;
        if (off_out) *off_out = s->off + rel;
        if (avail_out) *avail_out = s->size - rel;
        return 1;
    }
    return 0;
}

static int pe_dir(uint32_t idx, uint32_t *rva_out, uint32_t *size_out)
{
    if (idx >= G.pe_ndirs || idx >= 16)
        return 0;
    uint32_t rva = G.pe_data_dir[idx][0];
    uint32_t sz = G.pe_data_dir[idx][1];
    if (!rva || !sz)
        return 0;
    if (rva_out) *rva_out = rva;
    if (size_out) *size_out = sz;
    return 1;
}

static int pe_cstr_rva(uint32_t rva, const uint8_t **s_out, size_t *len_out)
{
    uint64_t off = 0, avail = 0;
    if (!pe_rva_to_file(rva, &off, &avail) || !avail)
        return 0;
    const uint8_t *s = NULL;
    size_t nl = 0;
    str_at(G.map, G.size, off, &s, &nl);
    if (!s || !nl || nl > 1024)
        return 0;
    if (s_out) *s_out = s;
    if (len_out) *len_out = nl;
    return 1;
}

static int pe_va_is_exec(uint64_t va)
{
    if (!G.sec_valid || !G.secs)
        return 0;
    for (size_t i = 0; i < G.shnum; ++i) {
        const RexSec *s = &G.secs[i];
        if (!(s->flags & 4) || s->type == 8 || s->size == 0)
            continue;
        if (va >= s->addr && va - s->addr < s->size)
            return 1;
    }
    return 0;
}

static int pe_code_layout(const uint8_t *map, uint64_t size, uint64_t secoff,
                          uint16_t nsecs, uint64_t image_base)
{
    if (!nsecs || nsecs > 512 || secoff > size || nsecs * 40ull > size - secoff)
        return 0;
    int have_code = 0;
    for (uint16_t i = 0; i < nsecs; ++i) {
        const uint8_t *sh = map + secoff + i * 40ull;
        uint32_t vsize = rex_rd32(sh + 8), rva = rex_rd32(sh + 12);
        uint32_t rawsz = rex_rd32(sh + 16), rawoff = rex_rd32(sh + 20);
        uint64_t span = rawsz > vsize ? rawsz : vsize;
        if ((rawsz && (rawoff > size || rawsz > size - rawoff))
            || rva > UINT64_MAX - image_base || span > UINT64_MAX - image_base - rva)
            return 0;
        if (rawsz && (rex_rd32(sh + 36) & 0x20000000u))
            have_code = 1;
    }
    return have_code;
}

static int pe_try_open_image(const uint8_t *map, uint64_t size)
{
    if (!map || size < 64 || map[0] != 'M' || map[1] != 'Z')
        return 0;
    uint32_t peoff = rex_rd32(map + 60);
    if (peoff > size || size - peoff < 24 || memcmp(map + peoff, "PE\0\0", 4) != 0)
        return 0;
    uint16_t machine = rex_rd16(map + peoff + 4);
    uint16_t nsecs = rex_rd16(map + peoff + 6);
    uint16_t optsz = rex_rd16(map + peoff + 20);
    uint64_t optoff = (uint64_t)peoff + 24;
    if (optoff > size || optsz > size - optoff || optsz < 96
        || nsecs == 0 || nsecs > 512)
        return AN_ERR_FORMAT;
    uint16_t magic = rex_rd16(map + optoff);
    int pe32 = magic == 0x10b;
    int pe64 = magic == 0x20b;
    if (!pe32 && !pe64)
        return AN_ERR_UNSUPPORTED_FORMAT;
    if ((pe32 && machine != 0x14c) || (pe64 && machine != 0x8664))
        return AN_ERR_UNSUPPORTED_FORMAT;
    uint32_t opt_hdr = pe64 ? 112u : 96u;
    if (optsz < opt_hdr)
        return AN_ERR_FORMAT;
    uint32_t entry_rva = rex_rd32(map + optoff + 16);
    uint64_t image_base = pe64 ? rex_rd64(map + optoff + 24) : rex_rd32(map + optoff + 28);
    uint32_t image_size = rex_rd32(map + optoff + 56);
    uint32_t ndirs_raw = rex_rd32(map + optoff + (pe64 ? 108u : 92u));
    uint32_t ndirs = ndirs_raw;
    if (ndirs > 16) ndirs = 16;
    if ((uint64_t)ndirs * 8 > optsz - opt_hdr)
        ndirs = (uint32_t)((optsz - opt_hdr) / 8);
    uint64_t secoff = optoff + optsz;
    if (!pe_code_layout(map, size, secoff, nsecs, image_base))
        return AN_ERR_FORMAT;

    RexSec *secs = calloc(nsecs, sizeof *secs);
    if (!secs)
        return AN_ERR_OOM;
    memset(G.pe_sec_names, 0, sizeof G.pe_sec_names);
    size_t name_cursor = 0;
    int er = 0;
    for (uint16_t i = 0; i < nsecs; ++i) {
        const uint8_t *sh = map + secoff + (uint64_t)i * 40;
        uint32_t vsize = rex_rd32(sh + 8);
        uint32_t va = rex_rd32(sh + 12);
        uint32_t rawsz = rex_rd32(sh + 16);
        uint32_t rawoff = rex_rd32(sh + 20);
        uint32_t schars = rex_rd32(sh + 36);
        RexSec *s = &secs[i];
        size_t nl = 0;
        while (nl < 8 && sh[nl]) nl++;
        if (name_cursor + nl + 1 < sizeof G.pe_sec_names) {
            char *dst = G.pe_sec_names + name_cursor;
            memcpy(dst, sh, nl);
            dst[nl] = 0;
            s->name = (const uint8_t *)dst;
            s->name_len = nl;
            name_cursor += nl + 1;
        } else {
            s->name = (const uint8_t *)"";
            s->name_len = 0;
        }
        s->name_off = 0;
        s->type = rawsz ? 1 : 8;
        s->flags = 2 | (rawsz && (schars & 0x20000000u) ? 4 : 0);
        s->addr = image_base + va;
        s->off = rawsz ? rawoff : 0;
        s->size = rawsz ? rawsz : vsize;
        s->link = 0;
        s->info = rawsz && vsize > rawsz ? vsize - rawsz : 0;
        s->addralign = 0x1000;
        s->entsize = 0;
        if ((s->flags & 4) && er == 32)
            er = -1;
        if ((s->flags & 4) && er >= 0) {
            G.exec_ranges[er].addr = s->addr;
            G.exec_ranges[er].size = s->size;
            er++;
        }
    }
    G.secs = secs;
    G.sec_loaded = 1;
    G.sec_valid = 1;
    G.shnum = nsecs;
    G.e_shnum = nsecs;
    G.e_type = 2;
    G.e_machine = machine;
    G.elf_class = pe64 ? 2 : 1;
    G.arch = pe64 ? REX_ARCH_X86_64 : REX_ARCH_X86_32;
    G.e_entry = entry_rva && entry_rva <= UINT64_MAX - image_base
        && pe_va_is_exec(image_base + entry_rva) ? image_base + entry_rva : 0;
    G.e_phnum = 0;
    G.phnum = 0;
    G.exec_range_count = er;
    G.pe_image_base = image_base;
    G.pe_image_size = image_size;
    G.pe_ndirs = ndirs;
    memset(G.pe_data_dir, 0, sizeof G.pe_data_dir);
    for (uint32_t i = 0; i < ndirs; ++i) {
        const uint8_t *de = map + optoff + opt_hdr + (uint64_t)i * 8;
        G.pe_data_dir[i][0] = rex_rd32(de);
        G.pe_data_dir[i][1] = rex_rd32(de + 4);
    }
    G.pe_exports_loaded = 0;
    G.gots_loaded = 0;
    return 1;
}

static void pe_load_gots_unsorted(void)
{
    uint32_t dir_rva = 0, dir_sz = 0;
    if (pe_dir(PE_DIR_IMPORT, &dir_rva, &dir_sz)) {
    for (uint32_t di = 0; di < 1024; ++di) {
        uint64_t off = 0, avail = 0;
        if (!pe_rva_to_file(dir_rva + di * 20, &off, &avail) || avail < 20)
            break;
        const uint8_t *d = G.map + off;
        uint32_t oft = rex_rd32(d);
        uint32_t name_rva = rex_rd32(d + 12);
        uint32_t ft = rex_rd32(d + 16);
        if (!oft && !name_rva && !ft)
            break;
        if (!ft)
            continue;
        uint32_t thunk_rva = oft ? oft : ft;
        const uint8_t *dll_name = NULL;
        size_t dll_len = 0;
        if (!pe_cstr_rva(name_rva, &dll_name, &dll_len))
            continue;
        size_t stride = G.arch == REX_ARCH_X86_32 ? 4 : 8;
        for (uint32_t ti = 0; ti < 65536; ++ti) {
            uint64_t toff = 0, tavail = 0;
            if (thunk_rva > UINT32_MAX - ti * (uint32_t)stride
                || !pe_rva_to_file(thunk_rva + ti * (uint32_t)stride, &toff, &tavail)
                || tavail < stride)
                break;
            uint64_t entry = stride == 4 ? rex_rd32(G.map + toff) : rex_rd64(G.map + toff);
            if (!entry)
                break;
            if (stride == 4 ? (entry & (1ull << 31)) : (entry & (1ull << 63)))
                continue;
            uint64_t noff = 0, navail = 0;
            if (!pe_rva_to_file((uint32_t)entry + 2, &noff, &navail) || navail < 2)
                continue;
            const uint8_t *nm = NULL;
            size_t nl = 0;
            str_at(G.map, G.size, noff, &nm, &nl);
            if (!nm || !nl || nl > 1024)
                continue;
            if (G.ngots >= 65536)
                return;
            if (G.ngots == G.capgots) {
                size_t nc = G.capgots ? G.capgots * 2 : 64;
                GotRel *next = realloc(G.gots, nc * sizeof *next);
                if (!next)
                    return;
                G.gots = next;
                G.capgots = nc;
            }
            G.gots[G.ngots++] = (GotRel){
                .got = G.pe_image_base + ft + (uint64_t)ti * stride,
                .name = nm,
                .name_len = nl,
                .lib = dll_name,
                .lib_len = dll_len,
            };
        }
    }
    }
    /* Delay-load imports have their own descriptor table (data directory 13).
       Their IAT slots are loaded indirectly just like the normal IAT. */
    dir_rva = dir_sz = 0;
    if (!pe_dir(PE_DIR_DELAY_IMPORT, &dir_rva, &dir_sz))
        return;
    size_t dstride = G.arch == REX_ARCH_X86_32 ? 4 : 8;
    for (uint32_t di = 0; di < 256; ++di) {
        if (dir_rva > UINT32_MAX - di * 32)
            break;
        uint64_t off = 0, avail = 0;
        if (!pe_rva_to_file(dir_rva + di * 32, &off, &avail) || avail < 32)
            break;
        const uint8_t *d = G.map + off;
        uint32_t attrs = rex_rd32(d);
        uint32_t name_rva = rex_rd32(d + 4);
        uint32_t iat_rva = rex_rd32(d + 12);
        uint32_t int_rva = rex_rd32(d + 16);
        if (!attrs && !name_rva && !iat_rva && !int_rva)
            break;
        uint32_t thunk_rva = int_rva ? int_rva : iat_rva;
        if (!thunk_rva)
            continue;
        for (uint32_t ti = 0; ti < 65536; ++ti) {
            if (thunk_rva > UINT32_MAX - ti * (uint32_t)dstride
                || iat_rva > UINT32_MAX - ti * (uint32_t)dstride)
                break;
            uint64_t toff = 0, tavail = 0;
            if (!pe_rva_to_file(thunk_rva + ti * (uint32_t)dstride, &toff, &tavail)
                || tavail < dstride)
                break;
            uint64_t entry = dstride == 4 ? rex_rd32(G.map + toff)
                                          : rex_rd64(G.map + toff);
            if (!entry)
                break;
            if (dstride == 4 ? (entry & (1ull << 31)) : (entry & (1ull << 63)))
                continue;
            uint64_t noff = 0, navail = 0;
            if (!pe_rva_to_file((uint32_t)entry + 2, &noff, &navail) || navail < 2)
                continue;
            const uint8_t *nm = NULL;
            size_t nl = 0;
            str_at(G.map, G.size, noff, &nm, &nl);
            if (!nm || !nl || nl > 1024)
                continue;
            if (G.ngots >= 65536)
                return;
            if (G.ngots == G.capgots) {
                size_t nc = G.capgots ? G.capgots * 2 : 64;
                GotRel *next = realloc(G.gots, nc * sizeof *next);
                if (!next)
                    return;
                G.gots = next;
                G.capgots = nc;
            }
            G.gots[G.ngots++] = (GotRel){
                .got = G.pe_image_base + iat_rva + (uint64_t)ti * dstride,
                .name = nm,
                .name_len = nl,
            };
        }
    }
}

static int pe_export_compare(const void *a, const void *b)
{
    const RexPeSym *x = a, *y = b;
    if (x->va < y->va) return -1;
    if (x->va > y->va) return 1;
    return 0;
}

static void coff_build_symbols(void);

static void pe_build_exports(void)
{
    if (G.pe_exports_loaded)
        return;
    G.pe_exports_loaded = 1;
    if (G.coff_object) {
        coff_build_symbols();
        return;
    }
    uint32_t er = 0, es = 0;
    if (!pe_dir(PE_DIR_EXPORT, &er, &es))
        return;
    uint64_t off = 0, avail = 0;
    if (!pe_rva_to_file(er, &off, &avail) || avail < 40)
        return;
    const uint8_t *d = G.map + off;
    uint32_t nfuncs = rex_rd32(d + 20);
    uint32_t nnames = rex_rd32(d + 24);
    uint32_t funcs_rva = rex_rd32(d + 28);
    uint32_t names_rva = rex_rd32(d + 32);
    uint32_t ords_rva = rex_rd32(d + 36);
    if (!nfuncs || !nnames || !funcs_rva || !names_rva || !ords_rva)
        return;
    if (nfuncs > 65535) nfuncs = 65535;
    if (nnames > 65535) nnames = 65535;
    size_t cap = nnames < 4096 ? nnames : 4096;
    RexPeSym *tab = malloc(cap * sizeof *tab);
    if (!tab)
        return;
    size_t n = 0;
    for (uint32_t i = 0; i < nnames; ++i) {
        uint64_t noff = 0, navail = 0;
        if (!pe_rva_to_file(names_rva + i * 4, &noff, &navail) || navail < 4)
            break;
        uint32_t name_rva = rex_rd32(G.map + noff);
        const uint8_t *nm = NULL;
        size_t nl = 0;
        if (!pe_cstr_rva(name_rva, &nm, &nl))
            continue;
        uint64_t ooff = 0, oavail = 0;
        if (!pe_rva_to_file(ords_rva + i * 2, &ooff, &oavail) || oavail < 2)
            continue;
        uint16_t ord = rex_rd16(G.map + ooff);
        if (ord >= nfuncs)
            continue;
        uint64_t foff = 0, favail = 0;
        if (!pe_rva_to_file(funcs_rva + (uint32_t)ord * 4, &foff, &favail) || favail < 4)
            continue;
        uint32_t frva = rex_rd32(G.map + foff);
        if (!frva)
            continue;
        if (n == cap) {
            if (cap >= 65535)
                break;
            size_t nc = cap * 2;
            if (nc > 65535) nc = 65535;
            RexPeSym *next = realloc(tab, nc * sizeof *next);
            if (!next)
                break;
            tab = next;
            cap = nc;
        }
        tab[n++] = (RexPeSym){
            .va = G.pe_image_base + frva,
            .name = nm,
            .name_len = nl,
        };
    }
    if (!n) {
        free(tab);
        return;
    }
    qsort(tab, n, sizeof *tab, pe_export_compare);
    size_t unique = 0;
    for (size_t i = 0; i < n; ++i) {
        if (unique && tab[unique - 1].va == tab[i].va)
            continue;
        tab[unique++] = tab[i];
    }
    G.pe_exports = tab;
    G.npe_exports = unique;
    G.cappe_exports = cap;
}

static int pe_export_name_for_va(uint64_t va, const uint8_t **nm_out,
                                 size_t *nl_out)
{
    if (G.image_format == IMAGE_FMT_PE)
        pe_build_exports();
    else if (G.image_format != IMAGE_FMT_MACHO)
        return 0;
    size_t lo = 0, hi = G.npe_exports;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (G.pe_exports[mid].va < va) lo = mid + 1; else hi = mid;
    }
    if (lo < G.npe_exports && G.pe_exports[lo].va == va) {
        if (nm_out) *nm_out = G.pe_exports[lo].name;
        if (nl_out) *nl_out = G.pe_exports[lo].name_len;
        return 1;
    }
    return 0;
}
