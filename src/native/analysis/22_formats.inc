/* Multi-format static readers: PE/COFF (32/64 metadata), Mach-O (thin/fat),
   Java class files and WebAssembly modules. All readers are bounded, use
   lazy file mappings and never execute or mutate the input. */

static int fmt_open_map(const uint8_t *path, size_t path_len,
                        const uint8_t **map_out, size_t *sz_out)
{
    if (!path || path_len == 0 || path_len >= 4096 || memchr(path, 0, path_len))
        return AN_ERR_ARGS;
    char name[4096];
    memcpy(name, path, path_len);
    name[path_len] = 0;
    int fd = open(name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return AN_ERR_IO;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return AN_ERR_NOT_REGULAR;
    }
    if (st.st_size <= 0 || (uint64_t)st.st_size > (512ull << 20)) {
        close(fd);
        return AN_ERR_TRUNCATED;
    }
    size_t sz = (size_t)st.st_size;
    uint8_t *m = mmap(NULL, sz, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (m == MAP_FAILED)
        return AN_ERR_IO;
    *map_out = m;
    *sz_out = sz;
    return AN_OK;
}

static void fmt_close_map(const uint8_t *map, size_t sz)
{
    if (map && map != MAP_FAILED && sz)
        munmap((void *)map, sz);
}

static inline uint16_t fmt_rd16be(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static inline uint32_t fmt_rd32be(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline uint64_t fmt_rd64be(const uint8_t *p)
{
    return ((uint64_t)fmt_rd32be(p) << 32) | fmt_rd32be(p + 4);
}

static int fmt_uleb(const uint8_t *p, size_t sz, size_t *pos, uint64_t *out)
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

static void fmt_hex_blob(Buf *out, const uint8_t *p, size_t n)
{
    static const char hx[] = "0123456789abcdef";
    buf_ch(out, '"');
    for (size_t i = 0; i < n; ++i) {
        buf_ch(out, hx[p[i] >> 4]);
        buf_ch(out, hx[p[i] & 15]);
    }
    buf_ch(out, '"');
}

/* ---------------------------------------------------------------- PE/COFF */

static const char *pe_machine_name(uint16_t m)
{
    switch (m) {
    case 0x014c: return "i386";
    case 0x8664: return "x86-64";
    case 0x01c0: return "arm";
    case 0x01c4: return "armnt";
    case 0xaa64: return "aarch64";
    case 0x0200: return "ia64";
    case 0x5032: return "riscv32";
    case 0x5064: return "riscv64";
    default: return "unknown";
    }
}

static const char *pe_subsystem_name(uint16_t s)
{
    switch (s) {
    case 1: return "native";
    case 2: return "windows_gui";
    case 3: return "windows_cui";
    case 7: return "posix_cui";
    case 9: return "windows_ce_gui";
    case 10: return "efi_application";
    case 11: return "efi_boot_service_driver";
    case 12: return "efi_runtime_driver";
    case 13: return "efi_rom";
    case 16: return "windows_boot_application";
    default: return "unknown";
    }
}

static const char *pe_dir_name(unsigned idx)
{
    static const char *const names[16] = {
        "export", "import", "resource", "exception", "security", "basereloc",
        "debug", "architecture", "globalptr", "tls", "load_config", "bound_import",
        "iat", "delay_import", "clr_runtime", "reserved",
    };
    return idx < 16 ? names[idx] : "reserved";
}

static uint32_t pe_rva_to_offset_local(const uint8_t *map, size_t sz,
                                       uint64_t secoff, uint16_t nsecs,
                                       uint32_t rva, uint64_t *off_out,
                                       uint64_t *avail_out)
{
    for (uint16_t i = 0; i < nsecs; ++i) {
        uint64_t sh = secoff + (uint64_t)i * 40;
        if (sh + 40 > sz)
            return 0;
        uint32_t vsize = rex_rd32(map + sh + 8);
        uint32_t va = rex_rd32(map + sh + 12);
        uint32_t rawsz = rex_rd32(map + sh + 16);
        uint32_t rawoff = rex_rd32(map + sh + 20);
        uint32_t span = rawsz ? rawsz : vsize;
        if ((uint64_t)rva < va || (uint64_t)rva - va >= span)
            continue;
        uint64_t rel = (uint64_t)rva - va;
        if (rel >= rawsz || rawoff > sz || rawsz > sz - rawoff)
            return 0;
        if (off_out) *off_out = rawoff + rel;
        if (avail_out) *avail_out = rawsz - rel;
        return 1;
    }
    return 0;
}

typedef struct {
    const uint8_t *map;
    size_t sz;
    uint64_t secoff;
    uint16_t nsecs;
    uint64_t image_base;
    uint32_t image_size;
    uint16_t machine;
    uint16_t chars;
    uint16_t subsystem;
    uint32_t timestamp;
    uint32_t entry_rva;
    uint32_t size_headers;
    uint32_t checksum;
    uint16_t dll_chars;
    uint16_t major_linker, minor_linker;
    uint16_t major_os, minor_os;
    uint16_t major_sub, minor_sub;
    uint64_t size_stack_reserve, size_stack_commit;
    uint64_t size_heap_reserve, size_heap_commit;
    int plus;
    uint32_t ndirs;
    uint32_t dirs[16][2];
    uint16_t opt_magic;
} PeMeta;

static int pe_parse_meta(const uint8_t *map, size_t sz, PeMeta *m)
{
    memset(m, 0, sizeof *m);
    if (sz < 64 || map[0] != 'M' || map[1] != 'Z')
        return 0;
    uint32_t peoff = rex_rd32(map + 60);
    if ((uint64_t)peoff + 24 > sz || memcmp(map + peoff, "PE\0\0", 4) != 0)
        return 0;
    m->map = map;
    m->sz = sz;
    m->machine = rex_rd16(map + peoff + 4);
    m->nsecs = rex_rd16(map + peoff + 6);
    m->timestamp = rex_rd32(map + peoff + 8);
    uint16_t optsz = rex_rd16(map + peoff + 20);
    m->chars = rex_rd16(map + peoff + 22);
    uint64_t optoff = (uint64_t)peoff + 24;
    if (m->nsecs > 512 || optsz < 96 || optoff + optsz > sz)
        return 0;
    m->secoff = optoff + optsz;
    if ((uint64_t)m->nsecs * 40 > sz - m->secoff)
        return 0;
    m->opt_magic = rex_rd16(map + optoff);
    if (m->opt_magic == 0x20b) {
        m->plus = 1;
        if (optsz < 112)
            return 0;
        m->entry_rva = rex_rd32(map + optoff + 16);
        m->image_base = rex_rd64(map + optoff + 24);
        m->image_size = rex_rd32(map + optoff + 56);
        m->size_headers = rex_rd32(map + optoff + 60);
        m->checksum = rex_rd32(map + optoff + 64);
        m->subsystem = rex_rd16(map + optoff + 68);
        m->dll_chars = rex_rd16(map + optoff + 70);
        m->size_stack_reserve = rex_rd64(map + optoff + 72);
        m->size_stack_commit = rex_rd64(map + optoff + 80);
        m->size_heap_reserve = rex_rd64(map + optoff + 88);
        m->size_heap_commit = rex_rd64(map + optoff + 96);
        m->ndirs = rex_rd32(map + optoff + 108);
        if (m->ndirs > (uint32_t)((optsz - 112) / 8))
            m->ndirs = (uint32_t)((optsz - 112) / 8);
        if (m->ndirs > 16) m->ndirs = 16;
        for (uint32_t i = 0; i < m->ndirs; ++i) {
            m->dirs[i][0] = rex_rd32(map + optoff + 112 + (uint64_t)i * 8);
            m->dirs[i][1] = rex_rd32(map + optoff + 112 + (uint64_t)i * 8 + 4);
        }
    } else if (m->opt_magic == 0x10b) {
        m->plus = 0;
        m->entry_rva = rex_rd32(map + optoff + 16);
        m->image_base = rex_rd32(map + optoff + 28);
        m->image_size = rex_rd32(map + optoff + 56);
        m->size_headers = rex_rd32(map + optoff + 60);
        m->checksum = rex_rd32(map + optoff + 64);
        m->subsystem = rex_rd16(map + optoff + 68);
        m->dll_chars = rex_rd16(map + optoff + 70);
        m->size_stack_reserve = rex_rd32(map + optoff + 72);
        m->size_stack_commit = rex_rd32(map + optoff + 76);
        m->size_heap_reserve = rex_rd32(map + optoff + 80);
        m->size_heap_commit = rex_rd32(map + optoff + 84);
        m->ndirs = rex_rd32(map + optoff + 92);
        if (m->ndirs > (uint32_t)((optsz - 96) / 8))
            m->ndirs = (uint32_t)((optsz - 96) / 8);
        if (m->ndirs > 16) m->ndirs = 16;
        for (uint32_t i = 0; i < m->ndirs; ++i) {
            m->dirs[i][0] = rex_rd32(map + optoff + 96 + (uint64_t)i * 8);
            m->dirs[i][1] = rex_rd32(map + optoff + 96 + (uint64_t)i * 8 + 4);
        }
    } else {
        return 0;
    }
    m->major_linker = rex_rd16(map + optoff + 2);
    m->minor_linker = rex_rd16(map + optoff + 3);
    m->major_os = rex_rd16(map + optoff + 40);
    m->minor_os = rex_rd16(map + optoff + 42);
    m->major_sub = rex_rd16(map + optoff + 48);
    m->minor_sub = rex_rd16(map + optoff + 50);
    return 1;
}

static void pe_meta_cstr(const PeMeta *m, uint32_t rva, const uint8_t **s_out,
                         size_t *len_out)
{
    *s_out = (const uint8_t *)"";
    *len_out = 0;
    uint64_t off = 0, avail = 0;
    if (!pe_rva_to_offset_local(m->map, m->sz, m->secoff, m->nsecs, rva, &off, &avail))
        return;
    const uint8_t *p = NULL;
    size_t nl = 0;
    str_at(m->map, (size_t)(off + avail), off, &p, &nl);
    if (nl > 512) nl = 512;
    *s_out = p;
    *len_out = nl;
}

static void pe_emit_summary_fields(Buf *out, const PeMeta *m, int *f)
{
    buf_key(out, "format", f);
    buf_json_cstr(out, m->plus ? "PE32+" : "PE32", m->plus ? 5 : 4);
    buf_key(out, "machine_name", f);
    const char *mn = pe_machine_name(m->machine);
    buf_json_cstr(out, mn, strlen(mn));
    buf_dec_field(out, "machine", m->machine, f);
    buf_bool_field(out, "pe32plus", m->plus, f);
    buf_bool_field(out, "executable", (m->chars & 2) != 0, f);
    buf_bool_field(out, "dll", (m->chars & 0x2000) != 0, f);
    buf_bool_field(out, "large_address_aware", (m->chars & 0x20) != 0, f);
    buf_hex_field(out, "timestamp", m->timestamp, f);
    buf_dec_field(out, "sections", m->nsecs, f);
    buf_hex_field(out, "image_base", m->image_base, f);
    buf_hex_field(out, "entry_rva", m->entry_rva, f);
    buf_hex_field(out, "entry_va", m->image_base + m->entry_rva, f);
    buf_hex_field(out, "size_of_image", m->image_size, f);
    buf_hex_field(out, "size_of_headers", m->size_headers, f);
    buf_hex_field(out, "checksum", m->checksum, f);
    buf_key(out, "subsystem", f);
    const char *sn = pe_subsystem_name(m->subsystem);
    buf_json_cstr(out, sn, strlen(sn));
    buf_dec_field(out, "subsystem_id", m->subsystem, f);
    buf_dec_field(out, "major_linker", m->major_linker, f);
    buf_dec_field(out, "minor_linker", m->minor_linker, f);
    buf_dec_field(out, "major_os", m->major_os, f);
    buf_dec_field(out, "minor_os", m->minor_os, f);
    buf_dec_field(out, "major_subsystem", m->major_sub, f);
    buf_dec_field(out, "minor_subsystem", m->minor_sub, f);
    buf_hex_field(out, "stack_reserve", m->size_stack_reserve, f);
    buf_hex_field(out, "stack_commit", m->size_stack_commit, f);
    buf_hex_field(out, "heap_reserve", m->size_heap_reserve, f);
    buf_hex_field(out, "heap_commit", m->size_heap_commit, f);
    buf_hex_field(out, "dll_characteristics", m->dll_chars, f);
    buf_bool_field(out, "aslr", (m->dll_chars & 0x0040) != 0, f);
    buf_bool_field(out, "dep", (m->dll_chars & 0x0100) != 0, f);
    buf_bool_field(out, "cfg_guard", (m->dll_chars & 0x4000) != 0, f);
    buf_bool_field(out, "high_entropy_va", (m->dll_chars & 0x0020) != 0, f);
    buf_bool_field(out, "force_integrity", (m->dll_chars & 0x0080) != 0, f);
    buf_bool_field(out, "no_seh", (m->dll_chars & 0x0400) != 0, f);
    buf_bool_field(out, "terminal_server_aware", (m->dll_chars & 0x8000) != 0, f);
    buf_bool_field(out, "guard_cf", (m->dll_chars & 0x4000) != 0, f);
    buf_key(out, "data_directories", f);
    buf_ch(out, '[');
    int df = 1;
    for (uint32_t i = 0; i < m->ndirs; ++i) {
        if (!m->dirs[i][0] && !m->dirs[i][1])
            continue;
        if (!df) buf_ch(out, ',');
        df = 0;
        buf_ch(out, '{');
        int e = 1;
        buf_key(out, "name", &e);
        const char *dn = pe_dir_name(i);
        buf_json_cstr(out, dn, strlen(dn));
        buf_hex_field(out, "rva", m->dirs[i][0], &e);
        buf_hex_field(out, "size", m->dirs[i][1], &e);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
}

static void pe_emit_rich_header(Buf *out, const PeMeta *m, int *f);
static void pe_emit_resources(Buf *out, const PeMeta *m, uint64_t limit, int *f);
static void pe_emit_delay_imports(Buf *out, const PeMeta *m, uint64_t limit, int *f);
static void pe_emit_load_config(Buf *out, const PeMeta *m, int *f);
static void pe_emit_debug_items(Buf *out, const PeMeta *m, int *f);
static void pe_emit_exception_items(Buf *out, const PeMeta *m, uint64_t limit, int *f);
static void pe_emit_security(Buf *out, const PeMeta *m, int *f);
static void pe_emit_tls_directory(Buf *out, const PeMeta *m, int *f);

static int emit_pe_query(Buf *out, const uint8_t *path, size_t path_len,
                         uint64_t limit)
{
    if (limit == 0) limit = 256;
    if (limit > 4096) limit = 4096;
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK)
        return rc;
    PeMeta m;
    if (!pe_parse_meta(map, sz, &m)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_hex_field(out, "size", sz, &f);
    pe_emit_summary_fields(out, &m, &f);
    pe_emit_rich_header(out, &m, &f);

    /* Sections. */
    buf_key(out, "section_items", &f);
    buf_ch(out, '[');
    for (uint16_t i = 0; i < m.nsecs && i < 256; ++i) {
        const uint8_t *sh = map + m.secoff + (uint64_t)i * 40;
        uint32_t vsize = rex_rd32(sh + 8);
        uint32_t va = rex_rd32(sh + 12);
        uint32_t rawsz = rex_rd32(sh + 16);
        uint32_t rawoff = rex_rd32(sh + 20);
        uint32_t schars = rex_rd32(sh + 36);
        size_t nl = 0;
        while (nl < 8 && sh[nl]) nl++;
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int sf = 1;
        buf_str_field(out, "name", sh, nl, &sf);
        buf_hex_field(out, "virtual_address", va, &sf);
        buf_hex_field(out, "virtual_size", vsize, &sf);
        buf_hex_field(out, "raw_offset", rawoff, &sf);
        buf_hex_field(out, "raw_size", rawsz, &sf);
        buf_hex_field(out, "characteristics", schars, &sf);
        buf_key(out, "permissions", &sf);
        char perms[4];
        int pn = 0;
        perms[pn++] = (schars & 0x40000000) ? 'r' : '-';
        perms[pn++] = (schars & 0x80000000) ? 'w' : '-';
        perms[pn++] = (schars & 0x20000000) ? 'x' : '-';
        buf_json_cstr(out, perms, (size_t)pn);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');

    /* Imports: descriptor + thunks, both PE32 and PE32+. */
    uint64_t imp_total = 0, imp_emitted = 0;
    int imp_trunc = 0;
    buf_key(out, "import_items", &f);
    buf_ch(out, '[');
    int ifirst = 1;
    if (m.ndirs > 1 && m.dirs[1][0] && m.dirs[1][1]) {
        uint32_t dir_rva = m.dirs[1][0];
        for (uint32_t di = 0; di < 2048; ++di) {
            uint64_t doff = 0, davail = 0;
            if (!pe_rva_to_offset_local(map, sz, m.secoff, m.nsecs,
                                        dir_rva + di * 20, &doff, &davail)
                || davail < 20)
                break;
            const uint8_t *d = map + doff;
            uint32_t oft = rex_rd32(d);
            uint32_t name_rva = rex_rd32(d + 12);
            uint32_t ft = rex_rd32(d + 16);
            if (!oft && !name_rva && !ft)
                break;
            const uint8_t *dll = NULL;
            size_t dll_len = 0;
            pe_meta_cstr(&m, name_rva, &dll, &dll_len);
            uint32_t thunk_rva = oft ? oft : ft;
            size_t tsz = m.plus ? 8 : 4;
            for (uint32_t ti = 0; ti < 65536; ++ti) {
                uint64_t toff = 0, tavail = 0;
                if (!pe_rva_to_offset_local(map, sz, m.secoff, m.nsecs,
                                            thunk_rva + ti * (uint32_t)tsz,
                                            &toff, &tavail) || tavail < tsz)
                    break;
                uint64_t entry = m.plus ? rex_rd64(map + toff)
                                        : rex_rd32(map + toff);
                if (!entry)
                    break;
                imp_total++;
                int is_ord = m.plus ? (entry >> 63) != 0 : (entry & 0x80000000u) != 0;
                const uint8_t *fn = NULL;
                size_t fnl = 0;
                uint32_t hint = 0;
                uint32_t ord = 0;
                if (is_ord) {
                    ord = (uint32_t)(entry & 0xffff);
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
                if (imp_emitted >= limit) {
                    imp_trunc = 1;
                    continue;
                }
                if (!ifirst) buf_ch(out, ',');
                ifirst = 0;
                imp_emitted++;
                buf_ch(out, '{');
                int e = 1;
                buf_str_field(out, "dll", dll, dll_len, &e);
                if (is_ord) {
                    buf_dec_field(out, "ordinal", ord, &e);
                } else {
                    buf_dec_field(out, "hint", hint, &e);
                    buf_str_field(out, "name", fn ? fn : (const uint8_t *)"",
                                  fnl, &e);
                }
                buf_hex_field(out, "iat_rva", ft + ti * (uint32_t)tsz, &e);
                buf_hex_field(out, "iat_va", m.image_base + ft + ti * (uint64_t)tsz, &e);
                buf_ch(out, '}');
            }
        }
    }
    buf_ch(out, ']');
    buf_dec_field(out, "imports_total", imp_total, &f);
    buf_bool_field(out, "imports_truncated", imp_trunc, &f);
    pe_emit_delay_imports(out, &m, limit, &f);

    /* Exports (named, ordinal-only and forwarded exports). */
    uint64_t exp_total = 0, exp_emitted = 0, exp_named = 0;
    int exp_trunc = 0;
    uint32_t exp_dir_rva = 0, exp_dir_sz = 0;
    if (m.ndirs > 0 && m.dirs[0][0] && m.dirs[0][1]) {
        exp_dir_rva = m.dirs[0][0];
        exp_dir_sz = m.dirs[0][1];
    }
    buf_key(out, "export_items", &f);
    buf_ch(out, '[');
    int efirst = 1;
    uint8_t *ord_named = NULL;
    if (exp_dir_rva && exp_dir_sz) {
        uint64_t eoff = 0, eavail = 0;
        if (pe_rva_to_offset_local(map, sz, m.secoff, m.nsecs, exp_dir_rva,
                                   &eoff, &eavail) && eavail >= 40) {
            const uint8_t *ed = map + eoff;
            uint32_t nfuncs = rex_rd32(ed + 20);
            uint32_t nnames = rex_rd32(ed + 24);
            uint32_t funcs_rva = rex_rd32(ed + 28);
            uint32_t names_rva = rex_rd32(ed + 32);
            uint32_t ords_rva = rex_rd32(ed + 36);
            uint32_t base = rex_rd32(ed + 16);
            if (nfuncs > 65535) nfuncs = 65535;
            if (nnames > 65535) nnames = 65535;
            exp_total = nfuncs;
            if (nfuncs) ord_named = calloc((nfuncs + 7) / 8, 1);
            uint64_t emitted_named = 0;
            for (uint32_t i = 0; i < nnames; ++i) {
                uint64_t noff = 0, navail = 0;
                if (!pe_rva_to_offset_local(map, sz, m.secoff, m.nsecs,
                                            names_rva + i * 4, &noff, &navail)
                    || navail < 4)
                    break;
                uint32_t name_rva = rex_rd32(map + noff);
                const uint8_t *nm = NULL;
                size_t nl = 0;
                pe_meta_cstr(&m, name_rva, &nm, &nl);
                uint64_t ooff = 0, oavail = 0;
                if (!pe_rva_to_offset_local(map, sz, m.secoff, m.nsecs,
                                            ords_rva + i * 2, &ooff, &oavail)
                    || oavail < 2)
                    continue;
                uint16_t ord = rex_rd16(map + ooff);
                if (ord >= nfuncs)
                    continue;
                if (ord_named) ord_named[ord >> 3] |= (uint8_t)(1u << (ord & 7));
                uint64_t foff = 0, favail = 0;
                if (!pe_rva_to_offset_local(map, sz, m.secoff, m.nsecs,
                                            funcs_rva + (uint32_t)ord * 4,
                                            &foff, &favail) || favail < 4)
                    continue;
                uint32_t frva = rex_rd32(map + foff);
                emitted_named++;
                if (exp_emitted >= limit) { exp_trunc = 1; continue; }
                if (!efirst) buf_ch(out, ',');
                efirst = 0;
                exp_emitted++;
                exp_named++;
                buf_ch(out, '{');
                int e = 1;
                buf_str_field(out, "name", nm, nl, &e);
                buf_dec_field(out, "ordinal", (uint64_t)ord + base, &e);
                buf_hex_field(out, "rva", frva, &e);
                int fwd = frva >= exp_dir_rva && frva - exp_dir_rva < exp_dir_sz;
                if (fwd) {
                    const uint8_t *fs = NULL;
                    size_t fl = 0;
                    pe_meta_cstr(&m, frva, &fs, &fl);
                    buf_str_field(out, "forwarded", fs, fl, &e);
                } else {
                    buf_hex_field(out, "va", m.image_base + frva, &e);
                }
                buf_ch(out, '}');
            }
            (void)emitted_named;
            /* ordinal-only exports (no name) */
            for (uint32_t ord = 0; ord < nfuncs; ++ord) {
                if (ord_named && (ord_named[ord >> 3] & (1u << (ord & 7))))
                    continue;
                uint64_t foff = 0, favail = 0;
                if (!pe_rva_to_offset_local(map, sz, m.secoff, m.nsecs,
                                            funcs_rva + ord * 4, &foff, &favail)
                    || favail < 4)
                    continue;
                uint32_t frva = rex_rd32(map + foff);
                if (!frva) continue;
                if (exp_emitted >= limit) { exp_trunc = 1; continue; }
                if (!efirst) buf_ch(out, ',');
                efirst = 0;
                exp_emitted++;
                buf_ch(out, '{');
                int e = 1;
                buf_dec_field(out, "ordinal", (uint64_t)ord + base, &e);
                buf_hex_field(out, "rva", frva, &e);
                int fwd = frva >= exp_dir_rva && frva - exp_dir_rva < exp_dir_sz;
                if (fwd) {
                    const uint8_t *fs = NULL;
                    size_t fl = 0;
                    pe_meta_cstr(&m, frva, &fs, &fl);
                    buf_str_field(out, "forwarded", fs, fl, &e);
                } else {
                    buf_hex_field(out, "va", m.image_base + frva, &e);
                }
                buf_ch(out, '}');
            }
        }
    }
    free(ord_named);
    buf_ch(out, ']');
    buf_dec_field(out, "exports_total", exp_total, &f);
    buf_dec_field(out, "exports_named", exp_named, &f);
    buf_bool_field(out, "exports_truncated", exp_trunc, &f);
    pe_emit_resources(out, &m, limit, &f);
    pe_emit_load_config(out, &m, &f);
    pe_emit_exception_items(out, &m, limit, &f);
    pe_emit_security(out, &m, &f);

    /* Debug directory / PDB path. */
    const uint8_t *pdb = NULL;
    size_t pdb_len = 0;
    char guid[64] = {0};
    uint32_t pdb_age = 0;
    uint32_t debug_entries = 0;
    int has_pdb = 0;
    if (m.ndirs > 6 && m.dirs[6][0] && m.dirs[6][1]) {
        uint64_t doff = 0, davail = 0;
        if (pe_rva_to_offset_local(map, sz, m.secoff, m.nsecs, m.dirs[6][0],
                                   &doff, &davail)) {
            uint64_t dbg_bytes = m.dirs[6][1] < davail ? m.dirs[6][1] : davail;
            uint32_t entries = (uint32_t)(dbg_bytes / 28);
            if (entries > 64) entries = 64;
            debug_entries = entries;
            for (uint32_t i = 0; i < entries && !has_pdb; ++i) {
                const uint8_t *de = map + doff + i * 28;
                uint32_t dtype = rex_rd32(de + 12);
                uint32_t dsize = rex_rd32(de + 16);
                uint32_t draw = rex_rd32(de + 20);
                uint32_t dptr = rex_rd32(de + 24);
                if (dtype != 2 || dsize < 24)
                    continue;
                uint64_t off = 0, avail = 0;
                if (draw) {
                    if (!pe_rva_to_offset_local(map, sz, m.secoff, m.nsecs,
                                                draw, &off, &avail))
                        continue;
                } else {
                    if (dptr > sz) continue;
                    off = dptr;
                    avail = sz - dptr;
                }
                if (avail < 24 || dsize > avail || dsize > (1u << 20))
                    continue;
                const uint8_t *cv = map + off;
                if (memcmp(cv, "RSDS", 4) == 0) {
                    static const char hx[] = "0123456789abcdef";
                    int gp = 0;
                    for (int b = 0; b < 16; ++b) {
                        guid[gp++] = hx[cv[4 + b] >> 4];
                        guid[gp++] = hx[cv[4 + b] & 15];
                    }
                    guid[gp] = 0;
                    pdb_age = rex_rd32(cv + 20);
                    size_t offs = 24, limitn = dsize < (1u << 20) ? dsize : (1u << 20);
                    while (offs < limitn && cv[offs])
                        offs++;
                    if (offs > 24 && offs < limitn) {
                        pdb = cv + 24;
                        pdb_len = offs - 24;
                        has_pdb = 1;
                    }
                } else if (memcmp(cv, "NB10", 4) == 0 && dsize > 16) {
                    pdb_age = rex_rd32(cv + 12);
                    size_t offs = 16, limitn = dsize < (1u << 20) ? dsize : (1u << 20);
                    while (offs < limitn && cv[offs]) offs++;
                    if (offs > 16 && offs < limitn) {
                        pdb = cv + 16;
                        pdb_len = offs - 16;
                        has_pdb = 1;
                    }
                }
            }
        }
    }
    buf_key(out, "debug", &f);
    buf_ch(out, '{');
    int dbgf = 1;
    buf_dec_field(out, "entries", debug_entries, &dbgf);
    buf_bool_field(out, "has_pdb", has_pdb, &dbgf);
    if (has_pdb) {
        buf_str_field(out, "pdb", pdb, pdb_len, &dbgf);
        buf_dec_field(out, "pdb_age", pdb_age, &dbgf);
        if (guid[0])
            buf_str_field(out, "pdb_guid", (const uint8_t *)guid,
                          strlen(guid), &dbgf);
    }
    buf_ch(out, '}');
    pe_emit_debug_items(out, &m, &f);
    pe_emit_tls_directory(out, &m, &f);

    /* TLS callbacks and signing/overlay indicators. */
    buf_key(out, "tls_callbacks", &f);
    buf_ch(out, '[');
    int tfirst = 1;
    if (m.ndirs > 9 && m.dirs[9][0] && m.dirs[9][1]) {
        uint64_t toff = 0, tavail = 0;
        int tls_ok = pe_rva_to_offset_local(map, sz, m.secoff, m.nsecs,
                                            m.dirs[9][0], &toff, &tavail);
        size_t cb_off = m.plus ? 24 : 12;
        if (tls_ok && tavail >= cb_off + (m.plus ? 8 : 4)) {
            uint64_t cb_va = m.plus ? rex_rd64(map + toff + cb_off)
                                    : rex_rd32(map + toff + cb_off);
            if (cb_va >= m.image_base) {
                uint32_t cb_rva = (uint32_t)(cb_va - m.image_base);
                for (int i = 0; i < 32; ++i) {
                    uint64_t coff = 0, cavail = 0;
                    if (!pe_rva_to_offset_local(map, sz, m.secoff, m.nsecs,
                                                cb_rva + (uint32_t)i * (m.plus ? 8 : 4),
                                                &coff, &cavail)
                        || cavail < (m.plus ? 8u : 4u))
                        break;
                    uint64_t fn = m.plus ? rex_rd64(map + coff)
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
    buf_bool_field(out, "has_security_dir",
                   m.ndirs > 4 && m.dirs[4][0] && m.dirs[4][1], &f);
    uint64_t last_end = m.size_headers;
    for (uint16_t i = 0; i < m.nsecs; ++i) {
        const uint8_t *sh = map + m.secoff + (uint64_t)i * 40;
        uint64_t end = (uint64_t)rex_rd32(sh + 20) + rex_rd32(sh + 16);
        if (end > last_end) last_end = end;
    }
    if (last_end < sz) {
        buf_bool_field(out, "has_overlay", 1, &f);
        buf_hex_field(out, "overlay_offset", last_end, &f);
        buf_hex_field(out, "overlay_size", sz - last_end, &f);
    } else {
        buf_bool_field(out, "has_overlay", 0, &f);
    }
    buf_ch(out, '}');
    fmt_close_map(map, sz);
    return AN_OK;
}

/* --------------------------------------------------------------- Mach-O */

typedef struct {
    int be;
    int is64;
    uint32_t cputype;
    uint32_t cpusubtype;
    uint32_t filetype;
    uint32_t ncmds;
    uint32_t sizeofcmds;
    uint32_t flags;
} MachHdr;

static int mach_parse_hdr(const uint8_t *p, size_t avail, MachHdr *h)
{
    memset(h, 0, sizeof *h);
    if (avail < 28)
        return 0;
    if (p[0] == 0xcf && p[1] == 0xfa && p[2] == 0xed && p[3] == 0xfe) {
        h->is64 = 1; h->be = 0;
    } else if (p[0] == 0xfe && p[1] == 0xed && p[2] == 0xfa && p[3] == 0xcf) {
        h->is64 = 1; h->be = 1;
    } else if (p[0] == 0xce && p[1] == 0xfa && p[2] == 0xed && p[3] == 0xfe) {
        h->is64 = 0; h->be = 0;
    } else if (p[0] == 0xfe && p[1] == 0xed && p[2] == 0xfa && p[3] == 0xce) {
        h->is64 = 0; h->be = 1;
    } else {
        return 0;
    }
    if (avail < (h->is64 ? 32u : 28u))
        return 0;
    #define MRD16(o) (h->be ? fmt_rd16be(p + (o)) : rex_rd16(p + (o)))
    #define MRD32(o) (h->be ? fmt_rd32be(p + (o)) : rex_rd32(p + (o)))
    h->cputype = MRD32(4);
    h->cpusubtype = MRD32(8);
    h->filetype = MRD32(12);
    h->ncmds = MRD32(16);
    h->sizeofcmds = MRD32(20);
    h->flags = MRD32(24);
    #undef MRD16
    #undef MRD32
    return 1;
}

static const char *macho_cpu_name(uint32_t cpu)
{
    switch (cpu) {
    case 7: return "i386";
    case 0x01000007: return "x86-64";
    case 12: return "arm";
    case 0x0100000c: return "arm64";
    case 0x0200000c: return "arm64_32";
    case 18: return "ppc";
    case 0x01000012: return "ppc64";
    default: return "unknown";
    }
}

static const char *macho_filetype_name(uint32_t t)
{
    switch (t) {
    case 1: return "object";
    case 2: return "execute";
    case 3: return "fvmlib";
    case 4: return "core";
    case 5: return "preload";
    case 6: return "dylib";
    case 7: return "dylinker";
    case 8: return "bundle";
    case 9: return "dylib_stub";
    case 10: return "dsym";
    case 11: return "kext_bundle";
    case 12: return "fileset";
    default: return "unknown";
    }
}

typedef struct {
    char name[17];
    uint64_t vmaddr, vmsize, fileoff, filesize;
    uint32_t nsects;
} MachSegInfo;

typedef struct {
    Buf *out;
    const uint8_t *trie;
    size_t size;
    uint8_t *seen;
    uint64_t visited;
    uint64_t total;
    uint64_t emitted;
    uint64_t cap;
    int truncated;
    int first;
    uint64_t text_vm;
    int have_text;
} MachTrieWalk;

static int mach_sleb(const uint8_t *p, size_t sz, size_t *pos, int64_t *out)
{
    uint64_t v = 0;
    unsigned shift = 0;
    uint8_t b = 0;
    for (int i = 0; i < 10; ++i) {
        if (*pos >= sz) return 0;
        b = p[(*pos)++];
        v |= (uint64_t)(b & 0x7f) << shift;
        shift += 7;
        if (!(b & 0x80)) break;
    }
    if (shift < 64 && (b & 0x40))
        v |= ~0ull << shift;
    *out = (int64_t)v;
    return 1;
}

static void mach_fmt_version(uint32_t v, char *out, size_t cap)
{
    snprintf(out, cap, "%u.%u.%u", (v >> 16) & 0xffffu,
             (v >> 8) & 0xffu, v & 0xffu);
}

static void mach_fmt_source_version(uint64_t v, char *out, size_t cap)
{
    snprintf(out, cap, "%llu.%llu.%llu.%llu.%llu",
             (unsigned long long)((v >> 40) & 0xffffffu),
             (unsigned long long)((v >> 30) & 0x3ffu),
             (unsigned long long)((v >> 20) & 0x3ffu),
             (unsigned long long)((v >> 10) & 0x3ffu),
             (unsigned long long)(v & 0x3ffu));
}

static const char *mach_platform_name(uint32_t p)
{
    switch (p) {
    case 1: return "macos";
    case 2: return "ios";
    case 3: return "tvos";
    case 4: return "watchos";
    case 5: return "bridgeos";
    case 6: return "maccatalyst";
    case 7: return "iossimulator";
    case 8: return "tvossimulator";
    case 9: return "watchossimulator";
    case 10: return "driverkit";
    default: return "unknown";
    }
}

static const char *mach_tool_name(uint32_t t)
{
    switch (t) {
    case 1: return "clang";
    case 2: return "swift";
    case 3: return "ld";
    default: return "unknown";
    }
}

static const char *mach_bind_type_name(int t)
{
    switch (t) {
    case 0: return "pointer";
    case 1: return "text_absolute32";
    case 2: return "text_pcrel32";
    default: return "unknown";
    }
}

static const char *mach_reloc_type_name(uint32_t cpu, uint32_t t)
{
    if (cpu == 0x01000007) {
        static const char *const x[] = {
            "X86_64_RELOC_UNSIGNED", "X86_64_RELOC_SIGNED",
            "X86_64_RELOC_BRANCH", "X86_64_RELOC_GOT_LOAD",
            "X86_64_RELOC_GOT", "X86_64_RELOC_SUBTRACTOR",
            "X86_64_RELOC_SIGNED_1", "X86_64_RELOC_SIGNED_2",
            "X86_64_RELOC_SIGNED_4", "X86_64_RELOC_TLV",
            "X86_64_RELOC_PAIR",
        };
        return t < sizeof x / sizeof x[0] ? x[t] : "unknown";
    }
    if (cpu == 0x0100000c) {
        static const char *const a[] = {
            "ARM64_RELOC_UNSIGNED", "ARM64_RELOC_SUBTRACTOR",
            "ARM64_RELOC_BRANCH26", "ARM64_RELOC_PAGE21",
            "ARM64_RELOC_PAGEOFF12", "ARM64_RELOC_GOT_LOAD_PAGE21",
            "ARM64_RELOC_GOT_LOAD_PAGEOFF12", "ARM64_RELOC_POINTER_TO_GOT",
            "ARM64_RELOC_TLVP_LOAD_PAGE21", "ARM64_RELOC_TLVP_LOAD_PAGEOFF12",
            "ARM64_RELOC_ADDEND", "ARM64_RELOC_AUTHENTICATED_POINTER",
        };
        return t < sizeof a / sizeof a[0] ? a[t] : "unknown";
    }
    return "unknown";
}

static void mach_trie_walk(MachTrieWalk *w, uint64_t node, const char *prefix,
                           size_t plen, int depth)
{
    if (depth > 64 || node >= w->size || w->visited >= 8192) {
        w->truncated = 1;
        return;
    }
    if (w->seen[node]) return;
    w->seen[node] = 1;
    w->visited++;
    size_t pos = (size_t)node;
    uint64_t tsize = 0;
    if (!macho_uleb(w->trie, w->size, &pos, &tsize) || tsize > w->size - pos)
        return;
    size_t tend = pos + (size_t)tsize;
    if (tsize) {
        size_t q = pos;
        uint64_t flags = 0, val = 0, ord = 0;
        int reexport = 0, weak = 0, stub_resolver = 0, have_val = 0;
        const uint8_t *imp = NULL;
        size_t il = 0;
        if (macho_uleb(w->trie, tend, &q, &flags)) {
            reexport = (flags & 0x08u) != 0;
            weak = (flags & 0x04u) != 0;
            stub_resolver = (flags & 0x10u) != 0;
            if (reexport) {
                if (macho_uleb(w->trie, tend, &q, &ord) && q < tend) {
                    const uint8_t *z = memchr(w->trie + q, 0, tend - q);
                    if (z) { imp = w->trie + q; il = (size_t)(z - imp); }
                }
            } else if (macho_uleb(w->trie, tend, &q, &val)) {
                have_val = 1;
                if (stub_resolver && q < tend) {
                    uint64_t resolver = 0;
                    (void)macho_uleb(w->trie, tend, &q, &resolver);
                }
            }
        }
        w->total++;
        if (w->emitted >= w->cap) {
            w->truncated = 1;
        } else {
            if (!w->first) buf_ch(w->out, ',');
            w->first = 0;
            w->emitted++;
            buf_ch(w->out, '{');
            int xf = 1;
            buf_str_field(w->out, "name", (const uint8_t *)prefix, plen, &xf);
            buf_hex_field(w->out, "flags", flags, &xf);
            buf_dec_field(w->out, "kind", flags & 3u, &xf);
            buf_bool_field(w->out, "weak", weak, &xf);
            if (reexport) {
                buf_bool_field(w->out, "reexport", 1, &xf);
                buf_dec_field(w->out, "reexport_ordinal", ord, &xf);
                if (imp) buf_str_field(w->out, "reexport_name", imp, il, &xf);
            } else if (have_val) {
                uint64_t va = w->have_text && val <= UINT64_MAX - w->text_vm
                            ? w->text_vm + val : val;
                buf_hex_field(w->out, "address", va, &xf);
                buf_hex_field(w->out, "offset", val, &xf);
                if (stub_resolver) buf_bool_field(w->out, "stub_and_resolver", 1, &xf);
            }
            buf_ch(w->out, '}');
        }
    }
    pos = tend;
    if (pos < w->size) {
        uint8_t nchild = w->trie[pos++];
        for (uint32_t i = 0; i < nchild; ++i) {
            if (pos >= w->size) return;
            const uint8_t *nm = w->trie + pos;
            const uint8_t *z = memchr(nm, 0, w->size - pos);
            if (!z) return;
            size_t nl = (size_t)(z - nm);
            pos += nl + 1;
            uint64_t child = 0;
            if (!macho_uleb(w->trie, w->size, &pos, &child)) return;
            if (plen + nl >= 255) { w->truncated = 1; continue; }
            char next[256];
            memcpy(next, prefix, plen);
            memcpy(next + plen, nm, nl);
            next[plen + nl] = 0;
            mach_trie_walk(w, child, next, plen + nl, depth + 1);
        }
    }
}

static void mach_emit_exports(Buf *out, const uint8_t *map, size_t sz,
                              uint64_t off, uint64_t len, uint64_t limit,
                              uint64_t text_vm, int have_text, int *f)
{
    buf_key(out, "export_items", f);
    buf_ch(out, '[');
    uint64_t total = 0, emitted = 0;
    int trunc = 0;
    if (off && len && off <= sz && len <= sz - off && len <= (4ull << 20)) {
        MachTrieWalk w;
        memset(&w, 0, sizeof w);
        w.out = out;
        w.trie = map + off;
        w.size = (size_t)len;
        w.seen = calloc((size_t)len, 1);
        w.cap = limit && limit < 512 ? limit : 512;
        w.first = 1;
        w.text_vm = text_vm;
        w.have_text = have_text;
        if (w.seen) {
            mach_trie_walk(&w, 0, "", 0, 0);
            total = w.total;
            emitted = w.emitted;
            trunc = w.truncated;
            free(w.seen);
        } else {
            trunc = 1;
        }
    } else if (len) {
        trunc = 1;
    }
    buf_ch(out, ']');
    buf_dec_field(out, "exports_total", total, f);
    buf_dec_field(out, "exports_emitted", emitted, f);
    buf_bool_field(out, "exports_truncated", trunc, f);
}

typedef struct {
    Buf *out;
    const MachSegInfo *segs;
    size_t nsegs;
    const uint8_t *const *dylibs;
    const size_t *dylib_lens;
    size_t ndylibs;
    const uint8_t *symtab;
    uint64_t nsyms;
    const uint8_t *strtab;
    uint64_t strsize;
    const MachHdr *hdr;
    uint64_t total, emitted, cap;
    int first, trunc;
    const char *stream_name;
} MachBindCtx;

static void mach_emit_bind_one(MachBindCtx *bc, int ordinal, int type,
                               int segidx, uint64_t segoff, int64_t addend,
                               const char *sym, size_t symlen, int symflags,
                               int is_lazy)
{
    bc->total++;
    if (bc->emitted >= bc->cap) { bc->trunc = 1; return; }
    if (!bc->first) buf_ch(bc->out, ',');
    bc->first = 0;
    bc->emitted++;
    buf_ch(bc->out, '{');
    int xf = 1;
    buf_key(bc->out, "stream", &xf);
    buf_json_cstr(bc->out, bc->stream_name, strlen(bc->stream_name));
    buf_str_field(bc->out, "name", (const uint8_t *)sym, symlen, &xf);
    buf_hex_field(bc->out, "type", (uint64_t)type, &xf);
    buf_key(bc->out, "type_name", &xf);
    buf_json_cstr(bc->out, mach_bind_type_name(type), strlen(mach_bind_type_name(type)));
    buf_i64_field(bc->out, "dylib_ordinal", ordinal, &xf);
    const uint8_t *dyl = NULL;
    size_t dyl_len = 0;
    if (ordinal > 0 && (size_t)ordinal <= bc->ndylibs) {
        dyl = bc->dylibs[ordinal - 1];
        dyl_len = bc->dylib_lens[ordinal - 1];
    } else if (ordinal == -1) {
        dyl = (const uint8_t *)"main_executable";
        dyl_len = 15;
    } else if (ordinal == -2) {
        dyl = (const uint8_t *)"flat_lookup";
        dyl_len = 11;
    } else if (ordinal == -3) {
        dyl = (const uint8_t *)"weak_lookup";
        dyl_len = 11;
    } else if (ordinal == 0) {
        dyl = (const uint8_t *)"self";
        dyl_len = 4;
    }
    if (dyl) buf_str_field(bc->out, "dylib", dyl, dyl_len, &xf);
    if (segidx >= 0 && (size_t)segidx < bc->nsegs) {
        buf_dec_field(bc->out, "segment", (uint64_t)segidx, &xf);
        buf_hex_field(bc->out, "segment_offset", segoff, &xf);
        uint64_t va = bc->segs[segidx].vmaddr;
        if (va <= UINT64_MAX - segoff)
            buf_hex_field(bc->out, "address", va + segoff, &xf);
    }
    if (addend) buf_i64_field(bc->out, "addend", addend, &xf);
    if (symflags & 1) buf_bool_field(bc->out, "weak_import", 1, &xf);
    if (is_lazy) buf_bool_field(bc->out, "lazy", 1, &xf);
    buf_ch(bc->out, '}');
}

static void mach_emit_bind_stream(MachBindCtx *bc, const uint8_t *stream,
                                  size_t size, int ptrsize, int is_lazy)
{
    size_t pos = 0;
    uint64_t ops = 0;
    int ordinal = 0, type = 0, flags = 0, segidx = -1;
    uint64_t segoff = 0;
    int64_t addend = 0;
    char sym[512];
    size_t symlen = 0;
    while (pos < size && ops++ < 16384) {
        uint8_t b = stream[pos++];
        uint8_t op = b & 0xf0u, imm = b & 0x0fu;
        if (op == 0x00) continue;
        if (op == 0x10) { ordinal = imm; continue; }
        if (op == 0x20) {
            uint64_t v = 0;
            if (!macho_uleb(stream, size, &pos, &v)) break;
            ordinal = (int)v;
            continue;
        }
        if (op == 0x30) {
            ordinal = (imm & 8u) ? (int)(int8_t)(imm | 0xf0u) : (int)imm;
            continue;
        }
        if (op == 0x40) {
            flags = imm;
            size_t z = pos;
            while (z < size && stream[z]) z++;
            if (z >= size) break;
            symlen = z - pos;
            if (symlen >= sizeof sym) symlen = sizeof sym - 1;
            memcpy(sym, stream + pos, symlen);
            sym[symlen] = 0;
            pos = z + 1;
            continue;
        }
        if (op == 0x50) { type = imm; continue; }
        if (op == 0x60) {
            if (!mach_sleb(stream, size, &pos, &addend)) break;
            continue;
        }
        if (op == 0x70) {
            uint64_t v = 0;
            if (!macho_uleb(stream, size, &pos, &v)) break;
            segidx = imm;
            segoff = v;
            continue;
        }
        if (op == 0x80) {
            uint64_t v = 0;
            if (!macho_uleb(stream, size, &pos, &v)) break;
            segoff += v;
            continue;
        }
        if (op == 0x90) {
            mach_emit_bind_one(bc, ordinal, type, segidx, segoff, addend,
                               sym, symlen, flags, is_lazy);
            segoff += (uint64_t)ptrsize;
            continue;
        }
        if (op == 0xa0) {
            uint64_t v = 0;
            if (!macho_uleb(stream, size, &pos, &v)) break;
            mach_emit_bind_one(bc, ordinal, type, segidx, segoff, addend,
                               sym, symlen, flags, is_lazy);
            segoff += v + (uint64_t)ptrsize;
            continue;
        }
        if (op == 0xb0) {
            mach_emit_bind_one(bc, ordinal, type, segidx, segoff, addend,
                               sym, symlen, flags, is_lazy);
            segoff += (uint64_t)imm * (uint64_t)ptrsize + (uint64_t)ptrsize;
            continue;
        }
        if (op == 0xc0) {
            uint64_t count = 0, skip = 0;
            if (!macho_uleb(stream, size, &pos, &count)
                || !macho_uleb(stream, size, &pos, &skip))
                break;
            if (count > 4096) count = 4096;
            for (uint64_t i = 0; i < count; ++i) {
                mach_emit_bind_one(bc, ordinal, type, segidx, segoff, addend,
                                   sym, symlen, flags, is_lazy);
                segoff += skip + (uint64_t)ptrsize;
            }
            continue;
        }
        break;
    }
}

static void mach_emit_chained(Buf *out, const uint8_t *map, size_t sz,
                              uint64_t off, uint64_t len, uint64_t limit, int *f)
{
    buf_key(out, "chained_fixups", f);
    if (!off || !len || off > sz || len > sz - off || len < 28) {
        buf_lit(out, "null");
        return;
    }
    const uint8_t *d = map + off;
    uint32_t version = rex_rd32(d), starts_off = rex_rd32(d + 4);
    uint32_t imports_off = rex_rd32(d + 8), symbols_off = rex_rd32(d + 12);
    uint32_t imports_count = rex_rd32(d + 16), imports_format = rex_rd32(d + 20);
    uint32_t symbols_format = rex_rd32(d + 24);
    (void)starts_off;
    buf_ch(out, '{');
    int cf = 1;
    buf_hex_field(out, "version", version, &cf);
    buf_hex_field(out, "imports_format", imports_format, &cf);
    buf_hex_field(out, "symbols_format", symbols_format, &cf);
    buf_dec_field(out, "imports_count", imports_count, &cf);
    uint64_t row_sz = imports_format == 1 ? 4 : imports_format == 2 ? 8
                    : imports_format == 3 ? 16 : 0;
    int symbols_ok = symbols_format == 0 && symbols_off <= len
                  && imports_off <= len && row_sz;
    uint64_t cap = limit && limit < 512 ? limit : 512;
    uint64_t emitted = 0, parsed = 0;
    int trunc = 0;
    buf_key(out, "import_items", &cf);
    buf_ch(out, '[');
    if (symbols_ok) {
        for (uint64_t i = 0; i < imports_count && i < 4096; ++i) {
            uint64_t eoff = (uint64_t)imports_off + i * row_sz;
            if (eoff < imports_off || eoff + row_sz < eoff || eoff + row_sz > len) {
                trunc = 1;
                break;
            }
            uint64_t name_off = 0;
            int64_t addend = 0;
            uint32_t lib_ord = 0;
            int weak = 0;
            if (imports_format == 1) {
                uint32_t raw32 = rex_rd32(d + eoff);
                lib_ord = raw32 & 0xffu;
                weak = (int)((raw32 >> 8) & 1u);
                name_off = raw32 >> 9;
            } else if (imports_format == 2) {
                uint32_t raw32 = rex_rd32(d + eoff);
                lib_ord = raw32 & 0xffu;
                weak = (int)((raw32 >> 8) & 1u);
                name_off = raw32 >> 9;
                addend = (int32_t)rex_rd32(d + eoff + 4);
            } else {
                uint64_t raw = rex_rd64(d + eoff);
                lib_ord = (uint32_t)(raw & 0xffffu);
                weak = (int)((raw >> 16) & 1u);
                name_off = raw >> 32;
                addend = (int64_t)rex_rd64(d + eoff + 8);
            }
            parsed++;
            if (emitted >= cap) { trunc = 1; continue; }
            if (!symbols_ok) continue;
            uint64_t noff = (uint64_t)symbols_off + name_off;
            if (noff >= len) { trunc = 1; continue; }
            const uint8_t *nm = d + noff;
            const uint8_t *z = memchr(nm, 0, len - noff);
            size_t nl = z ? (size_t)(z - nm) : (len - noff < 256 ? (size_t)(len - noff) : 256);
            if (emitted) buf_ch(out, ',');
            buf_ch(out, '{');
            int xf = 1;
            buf_dec_field(out, "index", i, &xf);
            buf_str_field(out, "name", nm, nl, &xf);
            buf_hex_field(out, "lib_ordinal", lib_ord, &xf);
            buf_bool_field(out, "weak_import", weak, &xf);
            buf_hex_field(out, "symbol_offset", name_off, &xf);
            if (addend) buf_i64_field(out, "addend", addend, &xf);
            buf_ch(out, '}');
            emitted++;
            if (emitted == cap && i + 1 < imports_count) { trunc = 1; }
        }
    }
    buf_ch(out, ']');
    buf_dec_field(out, "imports_parsed", parsed, &cf);
    buf_dec_field(out, "imports_emitted", emitted, &cf);
    buf_bool_field(out, "imports_truncated", trunc, &cf);
    buf_ch(out, '}');
}

static void mach_emit_function_starts(Buf *out, const uint8_t *map, size_t sz,
                                      uint64_t off, uint64_t len, uint64_t limit,
                                      uint64_t text_vm, int have_text, int *f)
{
    uint64_t total = 0, emitted = 0;
    int trunc = 0;
    buf_key(out, "function_starts", f);
    buf_ch(out, '[');
    if (have_text && off && len && off <= sz && len <= sz - off && len <= (8ull << 20)) {
        const uint8_t *p = map + off;
        size_t fsz = (size_t)len, pos = 0;
        uint64_t cur = text_vm;
        while (pos < fsz && total < 262144) {
            uint64_t d = 0;
            if (!macho_uleb(p, fsz, &pos, &d) || d == 0) break;
            if (cur > UINT64_MAX - d) break;
            cur += d;
            total++;
            if (emitted >= (limit && limit < 512 ? limit : 512)) {
                trunc = 1;
                continue;
            }
            if (emitted) buf_ch(out, ',');
            buf_hex_str(out, cur);
            emitted++;
        }
    }
    buf_ch(out, ']');
    buf_dec_field(out, "function_starts_total", total, f);
    buf_dec_field(out, "function_starts_emitted", emitted, f);
    buf_bool_field(out, "function_starts_truncated", trunc, f);
}

static const uint8_t *mach_sym_name_at(const uint8_t *map, size_t sz, uint64_t off,
                                       uint64_t len, const MachHdr *h, uint64_t idx,
                                       uint64_t symoff, uint64_t nsyms,
                                       uint64_t stroff, uint64_t strsize,
                                       size_t *outlen)
{
    if (!h || idx >= nsyms || symoff > off + len || stroff > off + len) return NULL;
    size_t entsz = h->is64 ? 16 : 12;
    uint64_t sym_off = off + symoff + idx * entsz;
    if (sym_off + entsz > off + len) return NULL;
    const uint8_t *np = map + sym_off;
    uint32_t strx = h->be ? fmt_rd32be(np) : rex_rd32(np);
    if (strx >= strsize || off + stroff + strx >= sz) return NULL;
    const uint8_t *nm = map + off + stroff + strx;
    size_t maxl = (size_t)(strsize - strx);
    size_t nl = 0;
    while (nl < maxl && nm[nl]) nl++;
    if (outlen) *outlen = nl;
    return nm;
}

static void mach_emit_relocs(Buf *out, const uint8_t *map, size_t sz, uint64_t off,
                             uint64_t len, const MachHdr *h, uint64_t ext_off,
                             uint64_t ext_count, uint64_t loc_off, uint64_t loc_count,
                             uint64_t limit, uint64_t symoff, uint64_t nsyms,
                             uint64_t stroff, uint64_t strsize, int *f)
{
    uint64_t total = ext_count + loc_count;
    uint64_t cap = limit && limit < 512 ? limit : 512;
    uint64_t emitted = 0;
    int trunc = 0;
    buf_key(out, "relocation_items", f);
    buf_ch(out, '[');
    for (int table = 0; table < 2; ++table) {
        uint64_t roff = table == 0 ? ext_off : loc_off;
        uint64_t rcount = table == 0 ? ext_count : loc_count;
        if (rcount > 4096) rcount = 4096;
        for (uint64_t i = 0; i < rcount; ++i) {
            if (roff > len || (uint64_t)i > (len - roff) / 8
                || off > sz || off + roff + (uint64_t)i * 8 + 8 > sz
                || off + roff + (uint64_t)i * 8 + 8 < off) {
                trunc = 1;
                break;
            }
            uint64_t eoff = off + roff + i * 8;
            const uint8_t *rp = map + eoff;
            uint32_t w0 = h->be ? fmt_rd32be(rp) : rex_rd32(rp);
            uint32_t w1 = h->be ? fmt_rd32be(rp + 4) : rex_rd32(rp + 4);
            int scattered = (w0 & 0x80000000u) != 0;
            if (emitted >= cap) { trunc = 1; continue; }
            if (emitted) buf_ch(out, ',');
            buf_ch(out, '{');
            int xf = 1;
            buf_dec_field(out, "index", emitted, &xf);
            buf_key(out, "table", &xf);
            buf_json_cstr(out, table == 0 ? "external" : "local", table == 0 ? 8 : 5);
            if (scattered) {
                buf_bool_field(out, "scattered", 1, &xf);
                buf_hex_field(out, "raw0", w0, &xf);
                buf_hex_field(out, "raw1", w1, &xf);
            } else {
                int32_t addr = (int32_t)w0;
                uint32_t symnum = w1 & 0x00ffffffu;
                uint32_t pcrel = (w1 >> 24) & 1u;
                uint32_t length = (w1 >> 25) & 3u;
                uint32_t ext = (w1 >> 27) & 1u;
                uint32_t rtype = (w1 >> 28) & 0x0fu;
                buf_i64_field(out, "address", addr, &xf);
                buf_hex_field(out, "symbolnum", symnum, &xf);
                buf_bool_field(out, "pcrel", (int)pcrel, &xf);
                buf_dec_field(out, "length", length, &xf);
                buf_bool_field(out, "extern", (int)ext, &xf);
                buf_dec_field(out, "type", rtype, &xf);
                buf_key(out, "type_name", &xf);
                const char *tn = mach_reloc_type_name(h->cputype, rtype);
                buf_json_cstr(out, tn, strlen(tn));
                if (ext && symnum < nsyms) {
                    size_t nl = 0;
                    const uint8_t *nm = mach_sym_name_at(map, sz, off, len, h,
                                                         symnum, symoff, nsyms,
                                                         stroff, strsize, &nl);
                    if (nm && nl) buf_str_field(out, "symbol", nm, nl, &xf);
                }
            }
            buf_ch(out, '}');
            emitted++;
        }
    }
    buf_ch(out, ']');
    buf_dec_field(out, "relocations_total", total, f);
    buf_dec_field(out, "relocations_emitted", emitted, f);
    buf_bool_field(out, "relocations_truncated", trunc || total > emitted, f);
}

static void mach_emit_thin(Buf *out, const uint8_t *map, size_t sz,
                           uint64_t off, uint64_t len, uint64_t cursor,
                           uint64_t limit, int *f)
{
    if (off > sz || len > sz - off || len < 28)
        return;
    MachHdr h;
    if (!mach_parse_hdr(map + off, len, &h))
        return;
    buf_key(out, "header", f);
    buf_ch(out, '{');
    int hf = 1;
    buf_key(out, "magic", &hf);
    {
        const char *mag = h.is64 ? (h.be ? "MH_CIGAM_64" : "MH_MAGIC_64")
                                 : (h.be ? "MH_CIGAM" : "MH_MAGIC");
        buf_json_cstr(out, mag, strlen(mag));
    }
    buf_key(out, "cpu", &hf);
    const char *cn = macho_cpu_name(h.cputype);
    buf_json_cstr(out, cn, strlen(cn));
    buf_hex_field(out, "cputype", h.cputype, &hf);
    buf_hex_field(out, "cpusubtype", h.cpusubtype, &hf);
    buf_key(out, "filetype", &hf);
    const char *ftn = macho_filetype_name(h.filetype);
    buf_json_cstr(out, ftn, strlen(ftn));
    buf_hex_field(out, "filetype_id", h.filetype, &hf);
    buf_dec_field(out, "ncmds", h.ncmds, &hf);
    buf_hex_field(out, "flags", h.flags, &hf);
    buf_bool_field(out, "pie", (h.flags & 0x200000u) != 0, &hf);
    buf_bool_field(out, "allow_stack_execution", (h.flags & 0x20000u) != 0, &hf);
    buf_bool_field(out, "nx_stack", (h.flags & 0x20000u) == 0, &hf);
    buf_bool_field(out, "no_heap_execution", (h.flags & 0x1000000u) != 0, &hf);
    buf_bool_field(out, "two_level", (h.flags & 0x80u) != 0, &hf);
    buf_bool_field(out, "weak_defines", (h.flags & 0x8000u) != 0, &hf);
    buf_bool_field(out, "setuid_safe", (h.flags & 0x80000u) != 0, &hf);
    buf_ch(out, '}');

    uint64_t hdrsz = h.is64 ? 32 : 28;
    uint64_t cmd_end = hdrsz + h.sizeofcmds;
    if (cmd_end > len)
        cmd_end = len;
    uint64_t pos = hdrsz;
    uint64_t entryoff = 0;
    uint64_t text_vm = 0;
    int have_text = 0;
    int have_main = 0;
    uint64_t symoff = 0, nsyms = 0, stroff = 0, strsize = 0;
    int have_symtab = 0;
    uint32_t code_sig_off = 0, code_sig_size = 0;
    int have_codesig = 0;
    uint64_t dyld_rebase_off = 0, dyld_rebase_size = 0;
    uint64_t dyld_bind_off = 0, dyld_bind_size = 0;
    uint64_t dyld_weak_bind_off = 0, dyld_weak_bind_size = 0;
    uint64_t dyld_lazy_bind_off = 0, dyld_lazy_bind_size = 0;
    uint64_t dyld_export_off = 0, dyld_export_size = 0;
    uint64_t dyld_exports_trie_off = 0, dyld_exports_trie_size = 0;
    uint64_t chained_off = 0, chained_size = 0;
    uint64_t fnstarts_off = 0, fnstarts_size = 0;
    uint64_t dysym_extrel_off = 0, dysym_extrel_count = 0;
    uint64_t dysym_locrel_off = 0, dysym_locrel_count = 0;
    uint32_t enc_off = 0, enc_size = 0, enc_id = 0;
    int have_enc = 0;
    uint32_t build_platform = 0, build_minos = 0, build_sdk = 0, build_ntools = 0;
    int have_build = 0, have_minver = 0;
    uint64_t source_version = 0;
    int have_source_version = 0;
    char uuid[64] = {0};
    const uint8_t *dylibs[64];
    size_t dylib_lens[64];
    size_t ndylibs = 0;

    MachSegInfo segs[64];
    size_t nsegs = 0;
    buf_key(out, "sections", f);
    buf_ch(out, '[');
    int sec_first = 1;
    if (h.ncmds <= 65536) {
        for (uint32_t ci = 0; ci < h.ncmds && pos + 8 <= cmd_end; ++ci) {
            uint32_t cmd = h.be ? fmt_rd32be(map + off + pos) : rex_rd32(map + off + pos);
            uint32_t cmdsz = h.be ? fmt_rd32be(map + off + pos + 4) : rex_rd32(map + off + pos + 4);
            if (cmdsz < 8 || pos + cmdsz > cmd_end)
                break;
            const uint8_t *cp = map + off + pos;
            #define CRD32(o) (h.be ? fmt_rd32be(cp + (o)) : rex_rd32(cp + (o)))
            #define CRD64(o) (h.be ? fmt_rd64be(cp + (o)) : rex_rd64(cp + (o)))
            /* LC_SEGMENT / LC_SEGMENT_64 */
            if ((cmd == 0x19 && h.is64 && cmdsz >= 72)
                || (cmd == 0x01 && !h.is64 && cmdsz >= 56)) {
                size_t segname_lim = 16, nl = 0;
                while (nl < segname_lim && cp[8 + nl]) nl++;
                uint64_t vmaddr, vmsize, fileoff, filesize;
                uint32_t nsects;
                size_t secoff;
                if (h.is64) {
                    vmaddr = CRD64(24); vmsize = CRD64(32);
                    fileoff = CRD64(40); filesize = CRD64(48);
                    nsects = CRD32(64); secoff = 72;
                } else {
                    vmaddr = CRD32(24); vmsize = CRD32(28);
                    fileoff = CRD32(32); filesize = CRD32(36);
                    nsects = CRD32(48); secoff = 56;
                }
                if (nl == 6 && memcmp(cp + 8, "__TEXT", 6) == 0) {
                    text_vm = vmaddr;
                    have_text = 1;
                }
                if (nsegs < 64) {
                    int cpyl = nl < 16 ? (int)nl : 16;
                    memcpy(segs[nsegs].name, cp + 8, (size_t)cpyl);
                    segs[nsegs].name[cpyl] = 0;
                    segs[nsegs].vmaddr = vmaddr;
                    segs[nsegs].vmsize = vmsize;
                    segs[nsegs].fileoff = fileoff;
                    segs[nsegs].filesize = filesize;
                    segs[nsegs].nsects = nsects;
                    nsegs++;
                }
                size_t ssz = h.is64 ? 80 : 68;
                for (uint32_t si = 0; si < nsects; ++si) {
                    size_t so = secoff + (size_t)si * ssz;
                    if (so + ssz > cmdsz)
                        break;
                    const uint8_t *sp = cp + so;
                    size_t sl = 0, gl = 0;
                    while (sl < 16 && sp[sl]) sl++;
                    while (gl < 16 && sp[16 + gl]) gl++;
                    uint64_t saddr, ssize;
                    uint32_t soff, sflags;
                    if (h.is64) {
                        saddr = h.be ? fmt_rd64be(sp + 32) : rex_rd64(sp + 32);
                        ssize = h.be ? fmt_rd64be(sp + 40) : rex_rd64(sp + 40);
                        soff = h.be ? fmt_rd32be(sp + 48) : rex_rd32(sp + 48);
                        sflags = h.be ? fmt_rd32be(sp + 64) : rex_rd32(sp + 64);
                    } else {
                        saddr = h.be ? fmt_rd32be(sp + 32) : rex_rd32(sp + 32);
                        ssize = h.be ? fmt_rd32be(sp + 36) : rex_rd32(sp + 36);
                        soff = h.be ? fmt_rd32be(sp + 40) : rex_rd32(sp + 40);
                        sflags = h.be ? fmt_rd32be(sp + 56) : rex_rd32(sp + 56);
                    }
                    if (sec_first) sec_first = 0; else buf_ch(out, ',');
                    buf_ch(out, '{');
                    int xf = 1;
                    buf_str_field(out, "name", sp, sl, &xf);
                    buf_str_field(out, "segment", sp + 16, gl, &xf);
                    buf_hex_field(out, "addr", saddr, &xf);
                    buf_hex_field(out, "size", ssize, &xf);
                    buf_hex_field(out, "offset", soff, &xf);
                    buf_hex_field(out, "flags", sflags, &xf);
                    buf_ch(out, '}');
                }
            } else if (cmd == 0x02 && cmdsz >= 24) {
                symoff = CRD32(8); nsyms = CRD32(12);
                stroff = CRD32(16); strsize = CRD32(20);
                have_symtab = 1;
            } else if (cmd == 0x80000028 && cmdsz >= 24) { /* LC_MAIN */
                entryoff = CRD64(8);
                have_main = 1;
            } else if (cmd == 0x1b && cmdsz >= 24) { /* LC_UUID */
                static const char hx[] = "0123456789abcdef";
                int gp = 0;
                for (int b = 0; b < 16; ++b) {
                    uuid[gp++] = hx[cp[8 + b] >> 4];
                    uuid[gp++] = hx[cp[8 + b] & 15];
                }
                uuid[gp] = 0;
            } else if (cmd == 0x1d && cmdsz >= 16) {
                code_sig_off = CRD32(8);
                code_sig_size = CRD32(12);
                have_codesig = 1;
            } else if (cmd == 0x0b && cmdsz >= 80) {
                dysym_extrel_off = CRD32(64);
                dysym_extrel_count = CRD32(68);
                dysym_locrel_off = CRD32(72);
                dysym_locrel_count = CRD32(76);
            } else if (cmd == 0x26 && cmdsz >= 16) {
                fnstarts_off = CRD32(8);
                fnstarts_size = CRD32(12);
            } else if (cmd == 0x22 || cmd == 0x80000022u) {
                if (cmdsz >= 48) {
                    dyld_rebase_off = CRD32(8);
                    dyld_rebase_size = CRD32(12);
                    dyld_bind_off = CRD32(16);
                    dyld_bind_size = CRD32(20);
                    dyld_weak_bind_off = CRD32(24);
                    dyld_weak_bind_size = CRD32(28);
                    dyld_lazy_bind_off = CRD32(32);
                    dyld_lazy_bind_size = CRD32(36);
                    dyld_export_off = CRD32(40);
                    dyld_export_size = CRD32(44);
                }
            } else if (cmd == 0x80000033u && cmdsz >= 16) {
                dyld_exports_trie_off = CRD32(8);
                dyld_exports_trie_size = CRD32(12);
            } else if (cmd == 0x80000034u && cmdsz >= 16) {
                chained_off = CRD32(8);
                chained_size = CRD32(12);
            } else if (cmd == 0x32 && cmdsz >= 24) {
                build_platform = CRD32(8);
                build_minos = CRD32(12);
                build_sdk = CRD32(16);
                build_ntools = CRD32(20);
                have_build = 1;
            } else if ((cmd == 0x24 || cmd == 0x25 || cmd == 0x27) && cmdsz >= 16) {
                build_platform = cmd == 0x24 ? 1 : cmd == 0x25 ? 2 : 4;
                build_minos = CRD32(8);
                build_sdk = CRD32(12);
                have_minver = 1;
            } else if (cmd == 0x2a && cmdsz >= 16) {
                source_version = CRD64(8);
                have_source_version = 1;
            } else if ((cmd == 0x21 && cmdsz >= 20) || (cmd == 0x2c && cmdsz >= 24)) {
                enc_off = CRD32(8);
                enc_size = CRD32(12);
                enc_id = CRD32(16);
                have_enc = 1;
            } else if ((cmd == 0x0c || cmd == 0x0d || cmd == 0x18 || cmd == 0x1f
                        || (cmd & 0x7fffffffu) == 0x18 || (cmd & 0x7fffffffu) == 0x1f
                        || (cmd & 0x7fffffffu) == 0x0c || (cmd & 0x7fffffffu) == 0x0d)
                       && cmdsz >= 24) {
                uint32_t nameoff = CRD32(8);
                if (nameoff >= 24 && nameoff < cmdsz) {
                    size_t maxl = cmdsz - nameoff;
                    size_t nl = 0;
                    while (nl < maxl && cp[nameoff + nl]) nl++;
                    if (nl && ndylibs < 64) {
                        dylibs[ndylibs] = cp + nameoff;
                        dylib_lens[ndylibs] = nl;
                        ndylibs++;
                    }
                }
            }
            #undef CRD32
            #undef CRD64
            pos += cmdsz;
        }
    }
    buf_ch(out, ']');

    buf_key(out, "segments", f);
    buf_ch(out, '[');
    for (size_t i = 0; i < nsegs; ++i) {
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int sf = 1;
        buf_str_field(out, "name", (const uint8_t *)segs[i].name,
                      strlen(segs[i].name), &sf);
        buf_hex_field(out, "vmaddr", segs[i].vmaddr, &sf);
        buf_hex_field(out, "vmsize", segs[i].vmsize, &sf);
        buf_hex_field(out, "fileoff", segs[i].fileoff, &sf);
        buf_hex_field(out, "filesize", segs[i].filesize, &sf);
        buf_dec_field(out, "nsects", segs[i].nsects, &sf);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');

    buf_key(out, "dylibs", f);
    buf_ch(out, '[');
    for (size_t i = 0; i < ndylibs; ++i) {
        if (i) buf_ch(out, ',');
        buf_json_str(out, dylibs[i], dylib_lens[i]);
    }
    buf_ch(out, ']');
    buf_bool_field(out, "has_main", have_main, f);
    if (have_main) {
        buf_hex_field(out, "entry_file_offset", entryoff, f);
        if (have_text)
            buf_hex_field(out, "entry_va", text_vm + entryoff, f);
    }
    if (uuid[0])
        buf_str_field(out, "uuid", (const uint8_t *)uuid, strlen(uuid), f);
    buf_bool_field(out, "has_code_signature", have_codesig, f);
    if (have_codesig) {
        buf_hex_field(out, "code_signature_offset", code_sig_off, f);
        buf_dec_field(out, "code_signature_size", code_sig_size, f);
    }
    if (have_build || have_minver) {
        char mv[32], sv[32];
        mach_fmt_version(build_minos, mv, sizeof mv);
        mach_fmt_version(build_sdk, sv, sizeof sv);
        buf_key(out, "build_version", f);
        buf_ch(out, '{');
        int bf = 1;
        buf_key(out, "platform", &bf);
        const char *pn = mach_platform_name(build_platform);
        buf_json_cstr(out, pn, strlen(pn));
        buf_dec_field(out, "platform_id", build_platform, &bf);
        buf_str_field(out, "min_os", (const uint8_t *)mv, strlen(mv), &bf);
        buf_str_field(out, "sdk", (const uint8_t *)sv, strlen(sv), &bf);
        if (have_build)
            buf_dec_field(out, "tool_count", build_ntools, &bf);
        buf_ch(out, '}');
    }
    if (have_source_version) {
        char sv[64];
        mach_fmt_source_version(source_version, sv, sizeof sv);
        buf_hex_field(out, "source_version", source_version, f);
        buf_str_field(out, "source_version_string", (const uint8_t *)sv, strlen(sv), f);
    }
    if (have_enc) {
        buf_key(out, "encryption", f);
        buf_ch(out, '{');
        int ef = 1;
        buf_hex_field(out, "crypt_offset", enc_off, &ef);
        buf_hex_field(out, "crypt_size", enc_size, &ef);
        buf_dec_field(out, "crypt_id", enc_id, &ef);
        buf_ch(out, '}');
    }
    mach_emit_exports(out, map, sz, dyld_exports_trie_off ? dyld_exports_trie_off : off + dyld_export_off,
                      dyld_exports_trie_off ? dyld_exports_trie_size : dyld_export_size,
                      limit, text_vm, have_text, f);
    mach_emit_chained(out, map, sz, chained_off ? off + chained_off : 0,
                      chained_size, limit, f);
    {
        buf_key(out, "bind_items", f);
        buf_ch(out, '[');
        MachBindCtx bc;
        memset(&bc, 0, sizeof bc);
        bc.out = out;
        bc.segs = segs;
        bc.nsegs = nsegs;
        bc.dylibs = dylibs;
        bc.dylib_lens = dylib_lens;
        bc.ndylibs = ndylibs;
        bc.hdr = &h;
        bc.cap = limit && limit < 512 ? limit : 512;
        bc.first = 1;
        bc.stream_name = "bind";
        const uint8_t *sp = NULL;
        if (dyld_bind_size && off + dyld_bind_off <= sz
            && dyld_bind_size <= sz - (off + dyld_bind_off)) {
            sp = map + off + dyld_bind_off;
            mach_emit_bind_stream(&bc, sp, (size_t)dyld_bind_size, h.is64 ? 8 : 4, 0);
        }
        bc.stream_name = "weak_bind";
        if (dyld_weak_bind_size && off + dyld_weak_bind_off <= sz
            && dyld_weak_bind_size <= sz - (off + dyld_weak_bind_off)) {
            sp = map + off + dyld_weak_bind_off;
            mach_emit_bind_stream(&bc, sp, (size_t)dyld_weak_bind_size, h.is64 ? 8 : 4, 0);
        }
        bc.stream_name = "lazy_bind";
        if (dyld_lazy_bind_size && off + dyld_lazy_bind_off <= sz
            && dyld_lazy_bind_size <= sz - (off + dyld_lazy_bind_off)) {
            sp = map + off + dyld_lazy_bind_off;
            mach_emit_bind_stream(&bc, sp, (size_t)dyld_lazy_bind_size, h.is64 ? 8 : 4, 1);
        }
        buf_ch(out, ']');
        buf_dec_field(out, "bindings_total", bc.total, f);
        buf_dec_field(out, "bindings_emitted", bc.emitted, f);
        buf_bool_field(out, "bindings_truncated", bc.trunc, f);
    }
    mach_emit_function_starts(out, map, sz, fnstarts_off ? off + fnstarts_off : 0,
                              fnstarts_size, limit, text_vm, have_text, f);
    mach_emit_relocs(out, map, sz, off, len, &h,
                     dysym_extrel_off, dysym_extrel_count,
                     dysym_locrel_off, dysym_locrel_count,
                     limit, symoff, nsyms, stroff, strsize, f);

    /* Symbol table imports/exports (bounded, paginated over symbol index). */
    uint64_t total_syms = 0, emitted = 0, next_cursor = 0;
    int more = 0;
    buf_key(out, "symbol_items", f);
    buf_ch(out, '[');
    int sf = 1;
    if (have_symtab && symoff <= off + len && nsyms <= 2000000
        && stroff <= off + len && strsize <= 64ull << 20) {
        size_t entsz = h.is64 ? 16 : 12;
        if ((uint64_t)nsyms * entsz > len - (symoff > off ? symoff - off : 0))
            nsyms = (len - (symoff > off ? symoff - off : 0)) / entsz;
        const uint8_t *symp = map + off + symoff;
        const uint8_t *strp = map + off + stroff;
        total_syms = nsyms;
        for (uint64_t i = 0; i < nsyms; ++i) {
            const uint8_t *np = symp + i * entsz;
            uint32_t strx = h.be ? fmt_rd32be(np) : rex_rd32(np);
            uint8_t ntype = np[4];
            uint16_t ndesc = h.be ? fmt_rd16be(np + 6) : rex_rd16(np + 6);
            uint64_t nval = h.is64
                ? (h.be ? fmt_rd64be(np + 8) : rex_rd64(np + 8))
                : (h.be ? fmt_rd32be(np + 8) : rex_rd32(np + 8));
            if (strx >= strsize)
                continue;
            const uint8_t *nm = strp + strx;
            size_t maxl = strsize - strx;
            size_t nl = 0;
            while (nl < maxl && nm[nl]) nl++;
            if (!nl)
                continue;
            uint8_t type = ntype & 0x0e;
            int ext = (ntype & 0x01) != 0;
            const char *kind = NULL;
            if (type == 0x00 && ext) kind = "import";
            else if (type == 0x0e && ext) kind = "export";
            else if (type == 0x0c) kind = "export";
            else if (type == 0x02) kind = "section";
            else if (!(ntype & 0xe0)) continue;
            if (!kind)
                continue;
            if (cursor && total_syms >= 1) {
                /* cursor is a symbol index; simplified skip counter below */
            }
            if (emitted >= limit) {
                more = 1;
                next_cursor = i;
                break;
            }
            /* Skip symbols before cursor */
            if (i < cursor)
                continue;
            if (!sf) buf_ch(out, ',');
            sf = 0;
            emitted++;
            buf_ch(out, '{');
            int xf = 1;
            buf_str_field(out, "name", nm, nl, &xf);
            buf_key(out, "kind", &xf);
            buf_json_cstr(out, kind, strlen(kind));
            buf_hex_field(out, "value", nval, &xf);
            buf_hex_field(out, "desc", ndesc, &xf);
            buf_ch(out, '}');
            if (emitted == limit) {
                /* Peek whether more symbol rows follow */
                for (uint64_t j = i + 1; j < nsyms; ++j) {
                    const uint8_t *np2 = symp + j * entsz;
                    uint8_t t2 = np2[4];
                    uint8_t ty2 = t2 & 0x0e;
                    if ((ty2 == 0 && (t2 & 1)) || ((ty2 == 0x0e || ty2 == 0x0c) && (t2 & 1))
                        || ty2 == 0x02) {
                        more = 1;
                        next_cursor = j;
                        break;
                    }
                }
                if (more) break;
            }
        }
    }
    buf_ch(out, ']');
    buf_dec_field(out, "symbols_total", total_syms, f);
    buf_bool_field(out, "symbols_more", more, f);
    if (more) buf_dec_field(out, "next_symbol_cursor", next_cursor, f);
}

typedef struct {
    char sect[17];
    char seg[17];
    uint64_t addr, size;
    uint32_t offset, flags, reserved1, reserved2;
    uint32_t initprot;
} MachCatSec;

typedef struct {
    MachHdr h;
    const uint8_t *base;
    size_t len;
    MachCatSec secs[256];
    size_t nsecs;
    uint64_t symoff, nsyms, stroff, strsize;
    int have_symtab;
    uint64_t text_vm;
    int have_text;
    uint64_t fnstarts_off, fnstarts_size;
    uint64_t export_off, export_size;
    uint64_t trie_off, trie_size;
    uint64_t chained_off, chained_size;
    uint64_t bind_off, bind_size, weak_off, weak_size, lazy_off, lazy_size;
    uint64_t extrel_off, extrel_count, locrel_off, locrel_count;
    const uint8_t *dylibs[64];
    size_t dylib_lens[64];
    size_t ndylibs;
} MachCat;

static int mach_cat_init(const uint8_t *base, size_t len, MachCat *c)
{
    memset(c, 0, sizeof *c);
    if (!mach_parse_hdr(base, len, &c->h))
        return 0;
    c->base = base;
    c->len = len;
    uint64_t pos = c->h.is64 ? 32 : 28;
    uint64_t end = pos + c->h.sizeofcmds;
    if (end > len || c->h.ncmds > 65536)
        return 0;
    for (uint32_t ci = 0; ci < c->h.ncmds && pos + 8 <= end; ++ci) {
        uint32_t cmd = c->h.be ? fmt_rd32be(base + pos) : rex_rd32(base + pos);
        uint32_t sz = c->h.be ? fmt_rd32be(base + pos + 4) : rex_rd32(base + pos + 4);
        if (sz < 8 || sz > end - pos) break;
        const uint8_t *cp = base + pos;
        #define KRD16(o) (c->h.be ? fmt_rd16be(cp + (o)) : rex_rd16(cp + (o)))
        #define KRD32(o) (c->h.be ? fmt_rd32be(cp + (o)) : rex_rd32(cp + (o)))
        #define KRD64(o) (c->h.be ? fmt_rd64be(cp + (o)) : rex_rd64(cp + (o)))
        if ((cmd == 0x19 && c->h.is64 && sz >= 72)
            || (cmd == 0x01 && !c->h.is64 && sz >= 56)) {
            uint64_t vmaddr = c->h.is64 ? KRD64(24) : KRD32(24);
            uint32_t nsects = c->h.is64 ? KRD32(64) : KRD32(48);
            size_t so = c->h.is64 ? 72 : 56;
            size_t ss = c->h.is64 ? 80 : 68;
            uint32_t prot = (c->h.is64 ? KRD32(60) : KRD32(44)) & 7u;
            if (!c->have_text && memcmp(cp + 8, "__TEXT\0", 7) == 0) {
                c->text_vm = vmaddr;
                c->have_text = 1;
            }
            for (uint32_t si = 0; si < nsects && c->nsecs < 256; ++si) {
                if ((uint64_t)so + (uint64_t)(si + 1) * ss > sz) break;
                const uint8_t *sp = cp + so + (size_t)si * ss;
                MachCatSec *x = &c->secs[c->nsecs++];
                memset(x, 0, sizeof *x);
                size_t sl = 0, gl = 0;
                while (sl < 16 && sp[sl]) sl++;
                while (gl < 16 && sp[16 + gl]) gl++;
                memcpy(x->sect, sp, sl); x->sect[sl] = 0;
                memcpy(x->seg, sp + 16, gl); x->seg[gl] = 0;
                if (c->h.is64) {
                    x->addr = c->h.be ? fmt_rd64be(sp + 32) : rex_rd64(sp + 32);
                    x->size = c->h.be ? fmt_rd64be(sp + 40) : rex_rd64(sp + 40);
                    x->offset = c->h.be ? fmt_rd32be(sp + 48) : rex_rd32(sp + 48);
                    x->flags = c->h.be ? fmt_rd32be(sp + 64) : rex_rd32(sp + 64);
                    x->reserved1 = c->h.be ? fmt_rd32be(sp + 68) : rex_rd32(sp + 68);
                    x->reserved2 = c->h.be ? fmt_rd32be(sp + 72) : rex_rd32(sp + 72);
                } else {
                    x->addr = c->h.be ? fmt_rd32be(sp + 32) : rex_rd32(sp + 32);
                    x->size = c->h.be ? fmt_rd32be(sp + 36) : rex_rd32(sp + 36);
                    x->offset = c->h.be ? fmt_rd32be(sp + 40) : rex_rd32(sp + 40);
                    x->flags = c->h.be ? fmt_rd32be(sp + 56) : rex_rd32(sp + 56);
                    x->reserved1 = c->h.be ? fmt_rd32be(sp + 60) : rex_rd32(sp + 60);
                    x->reserved2 = c->h.be ? fmt_rd32be(sp + 64) : rex_rd32(sp + 64);
                }
                x->initprot = prot;
            }
        } else if (cmd == 0x02 && sz >= 24) {
            c->symoff = KRD32(8); c->nsyms = KRD32(12);
            c->stroff = KRD32(16); c->strsize = KRD32(20);
            c->have_symtab = 1;
        } else if (cmd == 0x0b && sz >= 80) {
            c->extrel_off = KRD32(64); c->extrel_count = KRD32(68);
            c->locrel_off = KRD32(72); c->locrel_count = KRD32(76);
        } else if (cmd == 0x26 && sz >= 16) {
            c->fnstarts_off = KRD32(8); c->fnstarts_size = KRD32(12);
        } else if ((cmd == 0x22 || cmd == 0x80000022u) && sz >= 48) {
            c->bind_off = KRD32(16); c->bind_size = KRD32(20);
            c->weak_off = KRD32(24); c->weak_size = KRD32(28);
            c->lazy_off = KRD32(32); c->lazy_size = KRD32(36);
            c->export_off = KRD32(40); c->export_size = KRD32(44);
        } else if (cmd == 0x80000033u && sz >= 16) {
            c->trie_off = KRD32(8); c->trie_size = KRD32(12);
        } else if (cmd == 0x80000034u && sz >= 16) {
            c->chained_off = KRD32(8); c->chained_size = KRD32(12);
        } else if ((cmd == 0x0c || cmd == 0x0d || cmd == 0x18 || cmd == 0x1f
                    || (cmd & 0x7fffffffu) == 0x18 || (cmd & 0x7fffffffu) == 0x1f
                    || (cmd & 0x7fffffffu) == 0x0c || (cmd & 0x7fffffffu) == 0x0d)
                   && sz >= 24) {
            uint32_t nameoff = KRD32(8);
            if (nameoff >= 24 && nameoff < sz && c->ndylibs < 64) {
                size_t nl = 0, maxl = sz - nameoff;
                while (nl < maxl && cp[nameoff + nl]) nl++;
                if (nl) {
                    c->dylibs[c->ndylibs] = cp + nameoff;
                    c->dylib_lens[c->ndylibs] = nl;
                    c->ndylibs++;
                }
            }
        }
        #undef KRD16
        #undef KRD32
        #undef KRD64
        pos += sz;
    }
    return 1;
}

static const uint8_t *mach_cat_sym(MachCat *c, uint64_t i, size_t *nl,
                                   uint8_t *ntype, uint8_t *sect, uint64_t *val,
                                   uint16_t *desc)
{
    if (!c->have_symtab || i >= c->nsyms || c->symoff > c->len
        || c->stroff > c->len || c->strsize > c->len - c->stroff)
        return NULL;
    size_t esz = c->h.is64 ? 16 : 12;
    if ((uint64_t)c->nsyms * esz > c->len - c->symoff)
        return NULL;
    const uint8_t *np = c->base + c->symoff + i * esz;
    uint32_t strx = c->h.be ? fmt_rd32be(np) : rex_rd32(np);
    if (strx >= c->strsize) return NULL;
    if (ntype) *ntype = np[4];
    if (sect) *sect = np[5];
    if (desc) *desc = c->h.be ? fmt_rd16be(np + 6) : rex_rd16(np + 6);
    if (val) *val = c->h.is64
        ? (c->h.be ? fmt_rd64be(np + 8) : rex_rd64(np + 8))
        : (c->h.be ? fmt_rd32be(np + 8) : rex_rd32(np + 8));
    const uint8_t *nm = c->base + c->stroff + strx;
    size_t maxl = (size_t)(c->strsize - strx), n = 0;
    while (n < maxl && nm[n]) n++;
    if (!n) return NULL;
    if (nl) *nl = n;
    return nm;
}

static int macho_is_fat(const uint8_t *map, size_t sz)
{
    if (sz < 8)
        return 0;
    return (map[0] == 0xca && map[1] == 0xfe && map[2] == 0xba
            && (map[3] == 0xbe || map[3] == 0xbf))
        || (map[0] == 0xbe && map[1] == 0xba && map[2] == 0xfe && map[3] == 0xca)
        || (map[0] == 0xbf && map[1] == 0xba && map[2] == 0xfe && map[3] == 0xca);
}

static int mach_cat_open(const uint8_t *map, size_t sz, MachCat *c)
{
    if (macho_is_fat(map, sz)) {
        int be = map[0] == 0xca && map[1] == 0xfe;
        int is64 = map[3] == 0xbf || map[0] == 0xbf;
        uint32_t n = be ? fmt_rd32be(map + 4) : rex_rd32(map + 4);
        if (!n || n > 32 || 8ull + (uint64_t)n * (is64 ? 32 : 20) > sz)
            return 0;
        const uint8_t *ae = map + 8;
        uint64_t off = is64
            ? (be ? fmt_rd64be(ae + 8) : rex_rd64(ae + 8))
            : (be ? fmt_rd32be(ae + 8) : rex_rd32(ae + 8));
        uint64_t len = is64
            ? (be ? fmt_rd64be(ae + 16) : rex_rd64(ae + 16))
            : (be ? fmt_rd32be(ae + 12) : rex_rd32(ae + 12));
        if (off > sz || len > sz - off) return 0;
        return mach_cat_init(map + off, (size_t)len, c);
    }
    return mach_cat_init(map, sz, c);
}

static int emit_macho_query(Buf *out, const uint8_t *path, size_t path_len,
                            uint64_t cursor, uint64_t limit)
{
    if (limit == 0) limit = 256;
    if (limit > 4096) limit = 4096;
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK)
        return rc;
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_hex_field(out, "size", sz, &f);
    int fat_ok = 0;
    if (macho_is_fat(map, sz)) {
        int be = map[0] == 0xca && map[1] == 0xfe;
        int is64 = map[3] == 0xbf || map[0] == 0xbf;
        uint32_t nfat = be ? fmt_rd32be(map + 4) : rex_rd32(map + 4);
        if (nfat && nfat <= 32 && (uint64_t)nfat * (is64 ? 32 : 20) + 8 <= sz) {
            fat_ok = 1;
            buf_key(out, "format", &f);
            buf_json_cstr(out, "Mach-O Fat", 10);
            buf_key(out, "slices", &f);
            buf_ch(out, '[');
            for (uint32_t i = 0; i < nfat; ++i) {
                const uint8_t *ae = map + 8 + (uint64_t)i * (is64 ? 32 : 20);
                uint32_t cpu = be ? fmt_rd32be(ae) : rex_rd32(ae);
                uint32_t sub = be ? fmt_rd32be(ae + 4) : rex_rd32(ae + 4);
                uint64_t off = is64
                    ? (be ? fmt_rd64be(ae + 8) : rex_rd64(ae + 8))
                    : (be ? fmt_rd32be(ae + 8) : rex_rd32(ae + 8));
                uint64_t len = is64
                    ? (be ? fmt_rd64be(ae + 16) : rex_rd64(ae + 16))
                    : (be ? fmt_rd32be(ae + 12) : rex_rd32(ae + 12));
                if (i) buf_ch(out, ',');
                buf_ch(out, '{');
                int sf = 1;
                buf_key(out, "cpu", &sf);
                const char *cn = macho_cpu_name(cpu);
                buf_json_cstr(out, cn, strlen(cn));
                buf_hex_field(out, "cputype", cpu, &sf);
                buf_hex_field(out, "cpusubtype", sub, &sf);
                buf_hex_field(out, "offset", off, &sf);
                buf_hex_field(out, "size", len, &sf);
                buf_ch(out, '}');
            }
            buf_ch(out, ']');
            /* Parse first slice for details. */
            const uint8_t *ae0 = map + 8;
            uint64_t off0 = is64
                ? (be ? fmt_rd64be(ae0 + 8) : rex_rd64(ae0 + 8))
                : (be ? fmt_rd32be(ae0 + 8) : rex_rd32(ae0 + 8));
            uint64_t len0 = is64
                ? (be ? fmt_rd64be(ae0 + 16) : rex_rd64(ae0 + 16))
                : (be ? fmt_rd32be(ae0 + 12) : rex_rd32(ae0 + 12));
            buf_key(out, "first_slice", &f);
            buf_ch(out, '{');
            int ff = 1;
            mach_emit_thin(out, map, sz, off0, len0, cursor, limit, &ff);
            buf_ch(out, '}');
        }
    }
    if (!fat_ok) {
        MachHdr th;
        if (!mach_parse_hdr(map, sz, &th)) {
            fmt_close_map(map, sz);
            return AN_ERR_FORMAT;
        }
        buf_key(out, "format", &f);
        buf_json_cstr(out, "Mach-O", 6);
        mach_emit_thin(out, map, sz, 0, sz, cursor, limit, &f);
    }
    buf_ch(out, '}');
    fmt_close_map(map, sz);
    return AN_OK;
}

/* ----------------------------------------------------------- Java class */

static void jclass_cp_type(Buf *out, uint8_t tag)
{
    switch (tag) {
    case 1: buf_json_cstr(out, "Utf8", 4); break;
    case 3: buf_json_cstr(out, "Integer", 7); break;
    case 4: buf_json_cstr(out, "Float", 5); break;
    case 5: buf_json_cstr(out, "Long", 4); break;
    case 6: buf_json_cstr(out, "Double", 6); break;
    case 7: buf_json_cstr(out, "Class", 5); break;
    case 8: buf_json_cstr(out, "String", 6); break;
    case 9: buf_json_cstr(out, "Fieldref", 8); break;
    case 10: buf_json_cstr(out, "Methodref", 9); break;
    case 11: buf_json_cstr(out, "InterfaceMethodref", 18); break;
    case 12: buf_json_cstr(out, "NameAndType", 11); break;
    case 15: buf_json_cstr(out, "MethodHandle", 12); break;
    case 16: buf_json_cstr(out, "MethodType", 10); break;
    case 17: buf_json_cstr(out, "Dynamic", 7); break;
    case 18: buf_json_cstr(out, "InvokeDynamic", 13); break;
    case 19: buf_json_cstr(out, "Module", 6); break;
    case 20: buf_json_cstr(out, "Package", 7); break;
    default: buf_json_cstr(out, "Unknown", 7); break;
    }
}

typedef struct {
    uint8_t tag;
    uint16_t a, b;
    const uint8_t *utf;
    size_t utflen;
} JcCp;

static int jc_valid_utf_index(const JcCp *cp, uint16_t count, uint16_t idx)
{
    return idx != 0 && idx < count && cp[idx].tag == 1;
}

static int emit_class_query(Buf *out, const uint8_t *path, size_t path_len,
                            uint64_t limit)
{
    if (limit == 0) limit = 1024;
    if (limit > 4096) limit = 4096;
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK)
        return rc;
    if (sz < 24 || map[0] != 0xca || map[1] != 0xfe || map[2] != 0xba
        || map[3] != 0xbe) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    uint16_t minor = fmt_rd16be(map + 4), major = fmt_rd16be(map + 6);
    uint16_t cp_count = fmt_rd16be(map + 8);
    if (cp_count < 1 || cp_count > 65535) {
        fmt_close_map(map, sz);
        return AN_ERR_HEADER;
    }
    JcCp *cp = calloc(cp_count, sizeof *cp);
    if (!cp) { fmt_close_map(map, sz); return AN_ERR_OOM; }
    size_t pos = 10;
    int bad = 0;
    for (uint16_t i = 1; i < cp_count; ++i) {
        if (pos >= sz) { bad = 1; break; }
        uint8_t tag = map[pos++];
        cp[i].tag = tag;
        switch (tag) {
        case 1: {
            if (pos + 2 > sz) { bad = 1; break; }
            uint16_t l = fmt_rd16be(map + pos);
            pos += 2;
            if (pos + l > sz) { bad = 1; break; }
            cp[i].utf = map + pos;
            cp[i].utflen = l;
            pos += l;
            break;
        }
        case 3: case 4: case 9: case 10: case 11: case 12: case 17: case 18:
            if (pos + 4 > sz) { bad = 1; break; }
            cp[i].a = fmt_rd16be(map + pos);
            cp[i].b = fmt_rd16be(map + pos + 2);
            pos += 4;
            break;
        case 5: case 6:
            if (pos + 8 > sz) { bad = 1; break; }
            cp[i].a = fmt_rd16be(map + pos);
            cp[i].b = fmt_rd16be(map + pos + 2);
            pos += 8;
            i++;
            break;
        case 7: case 8: case 16: case 19: case 20:
            if (pos + 2 > sz) { bad = 1; break; }
            cp[i].a = fmt_rd16be(map + pos);
            pos += 2;
            break;
        case 15:
            if (pos + 3 > sz) { bad = 1; break; }
            cp[i].a = fmt_rd16be(map + pos + 1);
            cp[i].b = map[pos];
            pos += 3;
            break;
        default:
            bad = 1;
            break;
        }
        if (bad) break;
    }
    if (bad || pos + 8 > sz) {
        free(cp); fmt_close_map(map, sz);
        return AN_ERR_TRUNCATED;
    }
    uint16_t access = fmt_rd16be(map + pos);
    uint16_t this_cls = fmt_rd16be(map + pos + 2);
    uint16_t super_cls = fmt_rd16be(map + pos + 4);
    uint16_t iface_count = fmt_rd16be(map + pos + 6);
    pos += 8;
    if (pos + (size_t)iface_count * 2 > sz) {
        free(cp); fmt_close_map(map, sz);
        return AN_ERR_TRUNCATED;
    }
    const uint8_t *ifaces = map + pos;
    pos += (size_t)iface_count * 2;

    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_hex_field(out, "size", sz, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, "JavaClass", 9);
    buf_dec_field(out, "minor_version", minor, &f);
    buf_dec_field(out, "major_version", major, &f);
    buf_dec_field(out, "class_file_version", major, &f);
    buf_hex_field(out, "access_flags", access, &f);
    buf_dec_field(out, "constant_pool_count", cp_count, &f);
    buf_dec_field(out, "interfaces_count", iface_count, &f);

    buf_key(out, "this_class", &f);
    if (this_cls < cp_count && cp[this_cls].tag == 7
        && jc_valid_utf_index(cp, cp_count, cp[this_cls].a)) {
        uint16_t ni = cp[this_cls].a;
        buf_json_str(out, cp[ni].utf, cp[ni].utflen);
    } else {
        buf_json_str(out, (const uint8_t *)"", 0);
    }
    buf_key(out, "super_class", &f);
    if (super_cls == 0) {
        buf_lit(out, "null");
    } else if (super_cls < cp_count && cp[super_cls].tag == 7
               && jc_valid_utf_index(cp, cp_count, cp[super_cls].a)) {
        uint16_t ni = cp[super_cls].a;
        buf_json_str(out, cp[ni].utf, cp[ni].utflen);
    } else {
        buf_json_str(out, (const uint8_t *)"", 0);
    }
    buf_key(out, "interfaces", &f);
    buf_ch(out, '[');
    for (uint16_t i = 0; i < iface_count; ++i) {
        uint16_t ci = fmt_rd16be(ifaces + (size_t)i * 2);
        if (i) buf_ch(out, ',');
        if (ci < cp_count && cp[ci].tag == 7
            && jc_valid_utf_index(cp, cp_count, cp[ci].a)) {
            uint16_t ni = cp[ci].a;
            buf_json_str(out, cp[ni].utf, cp[ni].utflen);
        } else {
            buf_json_str(out, (const uint8_t *)"", 0);
        }
    }
    buf_ch(out, ']');

    uint64_t fields_total = 0, methods_total = 0, emitted_f = 0, emitted_m = 0;
    buf_key(out, "fields", &f);
    buf_ch(out, '[');
    int ff = 1;
    if (pos + 2 <= sz) {
        uint16_t nf = fmt_rd16be(map + pos);
        pos += 2;
        fields_total = nf;
        for (uint16_t i = 0; i < nf; ++i) {
            if (pos + 8 > sz) break;
            uint16_t fa = fmt_rd16be(map + pos);
            uint16_t fni = fmt_rd16be(map + pos + 2);
            uint16_t fdi = fmt_rd16be(map + pos + 4);
            uint16_t nac = fmt_rd16be(map + pos + 6);
            pos += 8;
            for (uint16_t a = 0; a < nac; ++a) {
                if (pos + 6 > sz) { pos = sz; break; }
                uint32_t alen = fmt_rd32be(map + pos + 2);
                pos += 6;
                if (alen > sz - pos) { pos = sz; break; }
                pos += alen;
            }
            if (emitted_f >= limit) continue;
            if (!ff) buf_ch(out, ',');
            ff = 0;
            emitted_f++;
            buf_ch(out, '{');
            int xf = 1;
            buf_hex_field(out, "access_flags", fa, &xf);
            if (jc_valid_utf_index(cp, cp_count, fni))
                buf_str_field(out, "name", cp[fni].utf, cp[fni].utflen, &xf);
            if (jc_valid_utf_index(cp, cp_count, fdi))
                buf_str_field(out, "descriptor", cp[fdi].utf, cp[fdi].utflen, &xf);
            buf_ch(out, '}');
        }
    }
    buf_ch(out, ']');
    buf_key(out, "methods", &f);
    buf_ch(out, '[');
    int mf = 1;
    if (pos + 2 <= sz) {
        uint16_t nm = fmt_rd16be(map + pos);
        pos += 2;
        methods_total = nm;
        for (uint16_t i = 0; i < nm; ++i) {
            if (pos + 8 > sz) break;
            uint16_t ma = fmt_rd16be(map + pos);
            uint16_t mni = fmt_rd16be(map + pos + 2);
            uint16_t mdi = fmt_rd16be(map + pos + 4);
            uint16_t nac = fmt_rd16be(map + pos + 6);
            pos += 8;
            uint32_t code_len = 0;
            int have_code = 0;
            for (uint16_t a = 0; a < nac; ++a) {
                if (pos + 6 > sz) { pos = sz; break; }
                uint16_t ani = fmt_rd16be(map + pos);
                uint32_t alen = fmt_rd32be(map + pos + 2);
                pos += 6;
                if (alen > sz - pos) { pos = sz; break; }
                if (ani < cp_count && cp[ani].tag == 1 && cp[ani].utflen == 4
                    && memcmp(cp[ani].utf, "Code", 4) == 0 && alen >= 8) {
                    have_code = 1;
                    code_len = fmt_rd32be(map + pos + 4);
                }
                pos += alen;
            }
            if (emitted_m >= limit) continue;
            if (!mf) buf_ch(out, ',');
            mf = 0;
            emitted_m++;
            buf_ch(out, '{');
            int xf = 1;
            buf_hex_field(out, "access_flags", ma, &xf);
            if (jc_valid_utf_index(cp, cp_count, mni))
                buf_str_field(out, "name", cp[mni].utf, cp[mni].utflen, &xf);
            if (jc_valid_utf_index(cp, cp_count, mdi))
                buf_str_field(out, "descriptor", cp[mdi].utf, cp[mdi].utflen, &xf);
            if (have_code) buf_dec_field(out, "code_length", code_len, &xf);
            buf_ch(out, '}');
        }
    }
    buf_ch(out, ']');
    buf_dec_field(out, "fields_total", fields_total, &f);
    buf_dec_field(out, "methods_total", methods_total, &f);
    buf_bool_field(out, "truncated", emitted_f < fields_total || emitted_m < methods_total, &f);
    buf_ch(out, '}');
    free(cp);
    fmt_close_map(map, sz);
    return AN_OK;
}

/* ---------------------------------------------------------------- WASM */

static const char *wasm_sec_name(uint8_t id)
{
    switch (id) {
    case 0: return "custom";
    case 1: return "type";
    case 2: return "import";
    case 3: return "function";
    case 4: return "table";
    case 5: return "memory";
    case 6: return "global";
    case 7: return "export";
    case 8: return "start";
    case 9: return "element";
    case 10: return "code";
    case 11: return "data";
    case 12: return "data_count";
    case 13: return "tag";
    default: return "unknown";
    }
}

static int wasm_rd_name(const uint8_t *p, size_t sz, size_t *pos,
                        const uint8_t **s_out, size_t *len_out)
{
    uint64_t l = 0;
    if (!fmt_uleb(p, sz, pos, &l) || l > sz - *pos || l > 4096)
        return 0;
    *s_out = p + *pos;
    *len_out = (size_t)l;
    *pos += (size_t)l;
    return 1;
}

static int wasm_valtype_size_supported(uint8_t t)
{
    (void)t;
    return 1;
}

static void wasm_emit_limits(Buf *out, const uint8_t *p, size_t sz, size_t *pos,
                             int *f)
{
    uint64_t flags = 0;
    if (!fmt_uleb(p, sz, pos, &flags)) return;
    uint64_t min = 0, max = 0;
    if (!fmt_uleb(p, sz, pos, &min)) return;
    buf_dec_field(out, "min", min, f);
    if (flags & 1) {
        if (fmt_uleb(p, sz, pos, &max))
            buf_dec_field(out, "max", max, f);
    }
}

static int emit_wasm_query(Buf *out, const uint8_t *path, size_t path_len,
                           uint64_t cursor, uint64_t limit)
{
    if (limit == 0) limit = 64;
    if (limit > 1024) limit = 1024;
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK)
        return rc;
    if (sz < 8 || rex_rd32(map) != 0x6d736100u || rex_rd32(map + 4) != 1) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_hex_field(out, "size", sz, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, "WebAssembly", 11);
    buf_dec_field(out, "version", 1, &f);

    typedef struct {
        const uint8_t *p;
        size_t sz;
    } WSect;
    WSect secs[64];
    uint8_t ids[64];
    size_t nsecs = 0;
    size_t pos = 8;
    while (pos < sz && nsecs < 64) {
        uint8_t id = map[pos++];
        uint64_t slen = 0;
        if (!fmt_uleb(map, sz, &pos, &slen) || slen > sz - pos)
            break;
        secs[nsecs].p = map + pos;
        secs[nsecs].sz = (size_t)slen;
        ids[nsecs] = id;
        nsecs++;
        pos += (size_t)slen;
    }
    buf_key(out, "sections", &f);
    buf_ch(out, '[');
    for (size_t i = 0; i < nsecs; ++i) {
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int sf = 1;
        buf_dec_field(out, "id", ids[i], &sf);
        buf_key(out, "name", &sf);
        const char *sn = wasm_sec_name(ids[i]);
        buf_json_cstr(out, sn, strlen(sn));
        buf_hex_field(out, "offset", (uint64_t)(secs[i].p - map), &sf);
        buf_hex_field(out, "size", secs[i].sz, &sf);
        if (ids[i] == 0) {
            size_t np = 0;
            const uint8_t *nm = NULL;
            size_t nl = 0;
            if (wasm_rd_name(secs[i].p, secs[i].sz, &np, &nm, &nl))
                buf_str_field(out, "custom_name", nm, nl, &sf);
        }
        buf_ch(out, '}');
    }
    buf_ch(out, ']');

    /* Function section: type index per defined function. */
    uint32_t func_types[4096];
    size_t nfunc_types = 0;
    /* Imported function count/types from import section. */
    size_t imported_funcs = 0;
    uint32_t imp_func_type = 0;
    int have_imp_func_type = 0;
    buf_key(out, "imports", &f);
    buf_ch(out, '[');
    int imp_first = 1;
    size_t imp_count = 0;
    int imp_trunc = 0;
    for (size_t i = 0; i < nsecs; ++i) {
        if (ids[i] == 3) {
            size_t p = 0;
            uint64_t cnt = 0;
            if (fmt_uleb(secs[i].p, secs[i].sz, &p, &cnt)) {
                for (uint64_t k = 0; k < cnt && k < 4096; ++k) {
                    uint64_t ti = 0;
                    if (!fmt_uleb(secs[i].p, secs[i].sz, &p, &ti))
                        break;
                    func_types[nfunc_types++] = (uint32_t)ti;
                }
            }
        } else if (ids[i] == 2) {
            size_t p = 0;
            uint64_t cnt = 0;
            if (!fmt_uleb(secs[i].p, secs[i].sz, &p, &cnt))
                continue;
            for (uint64_t k = 0; k < cnt; ++k) {
                const uint8_t *mod = NULL, *fld = NULL;
                size_t ml = 0, fl = 0;
                if (!wasm_rd_name(secs[i].p, secs[i].sz, &p, &mod, &ml)
                    || !wasm_rd_name(secs[i].p, secs[i].sz, &p, &fld, &fl)
                    || p >= secs[i].sz)
                    break;
                uint8_t kind = secs[i].p[p++];
                uint32_t typeidx = 0, table_min = 0;
                (void)table_min;
                if (kind == 0) {
                    uint64_t ti = 0;
                    if (!fmt_uleb(secs[i].p, secs[i].sz, &p, &ti))
                        break;
                    typeidx = (uint32_t)ti;
                    imported_funcs++;
                    if (!have_imp_func_type) {
                        have_imp_func_type = 1;
                        imp_func_type = typeidx;
                    }
                } else if (kind == 1) {
                    if (p >= secs[i].sz) break;
                    p++; /* reftype */
                    uint64_t flg = 0;
                    if (!fmt_uleb(secs[i].p, secs[i].sz, &p, &flg)) break;
                    uint64_t mn = 0;
                    if (!fmt_uleb(secs[i].p, secs[i].sz, &p, &mn)) break;
                    if (flg & 1) { uint64_t mx = 0; if (!fmt_uleb(secs[i].p, secs[i].sz, &p, &mx)) break; }
                } else if (kind == 2) {
                    uint64_t flg = 0;
                    if (!fmt_uleb(secs[i].p, secs[i].sz, &p, &flg)) break;
                    uint64_t mn = 0, mx = 0;
                    if (!fmt_uleb(secs[i].p, secs[i].sz, &p, &mn)) break;
                    if (flg & 1) { if (!fmt_uleb(secs[i].p, secs[i].sz, &p, &mx)) break; }
                } else if (kind == 3) {
                    if (p + 2 > secs[i].sz) break;
                    p += 2;
                } else {
                    break;
                }
                imp_count++;
                if (imp_count > 256) { imp_trunc = 1; continue; }
                if (!imp_first) buf_ch(out, ',');
                imp_first = 0;
                buf_ch(out, '{');
                int xf = 1;
                buf_str_field(out, "module", mod, ml, &xf);
                buf_str_field(out, "field", fld, fl, &xf);
                static const char *const kn[] = { "func", "table", "memory", "global" };
                const char *kname = kind < 4 ? kn[kind] : "unknown";
                buf_key(out, "kind", &xf);
                buf_json_cstr(out, kname, strlen(kname));
                if (kind == 0) buf_dec_field(out, "type_index", typeidx, &xf);
                buf_ch(out, '}');
            }
        }
    }
    buf_ch(out, ']');
    buf_dec_field(out, "imports_total", imp_count, &f);
    buf_bool_field(out, "imports_truncated", imp_trunc, &f);

    /* Exports. */
    buf_key(out, "exports", &f);
    buf_ch(out, '[');
    int exp_first = 1;
    size_t exp_count = 0;
    int exp_trunc = 0;
    for (size_t i = 0; i < nsecs; ++i) {
        if (ids[i] != 7)
            continue;
        size_t p = 0;
        uint64_t cnt = 0;
        if (!fmt_uleb(secs[i].p, secs[i].sz, &p, &cnt))
            continue;
        for (uint64_t k = 0; k < cnt; ++k) {
            const uint8_t *nm = NULL;
            size_t nl = 0;
            if (!wasm_rd_name(secs[i].p, secs[i].sz, &p, &nm, &nl) || p >= secs[i].sz)
                break;
            uint8_t kind = secs[i].p[p++];
            uint64_t idx = 0;
            if (!fmt_uleb(secs[i].p, secs[i].sz, &p, &idx))
                break;
            exp_count++;
            if (exp_count > 256) { exp_trunc = 1; continue; }
            if (!exp_first) buf_ch(out, ',');
            exp_first = 0;
            buf_ch(out, '{');
            int xf = 1;
            buf_str_field(out, "name", nm, nl, &xf);
            static const char *const kn[] = { "func", "table", "memory", "global", "tag" };
            const char *kname = kind < 5 ? kn[kind] : "unknown";
            buf_key(out, "kind", &xf);
            buf_json_cstr(out, kname, strlen(kname));
            buf_dec_field(out, "index", idx, &xf);
            buf_ch(out, '}');
        }
    }
    buf_ch(out, ']');
    buf_dec_field(out, "exports_total", exp_count, &f);
    buf_bool_field(out, "exports_truncated", exp_trunc, &f);

    /* Start function. */
    uint64_t start_fn = 0;
    int has_start = 0;
    for (size_t i = 0; i < nsecs; ++i) {
        if (ids[i] == 8) {
            size_t p = 0;
            if (fmt_uleb(secs[i].p, secs[i].sz, &p, &start_fn))
                has_start = 1;
        }
    }
    buf_bool_field(out, "has_start", has_start, &f);
    if (has_start) buf_dec_field(out, "start_function", start_fn, &f);

    /* Code section function bodies, paginated over defined function index. */
    buf_key(out, "function_items", &f);
    buf_ch(out, '[');
    size_t emitted = 0, didx = 0;
    int more = 0;
    uint64_t next_cursor = 0;
    for (size_t i = 0; i < nsecs; ++i) {
        if (ids[i] != 10)
            continue;
        size_t p = 0;
        uint64_t cnt = 0;
        if (!fmt_uleb(secs[i].p, secs[i].sz, &p, &cnt))
            break;
        for (uint64_t k = 0; k < cnt; ++k) {
            uint64_t bsize = 0;
            if (!fmt_uleb(secs[i].p, secs[i].sz, &p, &bsize)
                || bsize > secs[i].sz - p)
                break;
            uint64_t body_off = (uint64_t)(&secs[i].p[p] - map);
            size_t bend = (size_t)(p + bsize);
            size_t bp = p;
            uint64_t nlocals = 0;
            uint64_t ldecl = 0;
            int ok = fmt_uleb(secs[i].p, bend, &bp, &ldecl);
            if (ok && ldecl <= 100000) {
                for (uint64_t j = 0; j < ldecl; ++j) {
                    uint64_t n = 0;
                    if (!fmt_uleb(secs[i].p, bend, &bp, &n) || bp >= bend) { ok = 0; break; }
                    bp++;
                    nlocals += n;
                }
            }
            uint64_t fidx = imported_funcs + didx;
            if (fidx >= cursor && emitted < limit) {
                if (emitted) buf_ch(out, ',');
                buf_ch(out, '{');
                int xf = 1;
                buf_dec_field(out, "index", fidx, &xf);
                uint32_t tidx = didx < nfunc_types ? func_types[didx] : 0;
                buf_dec_field(out, "type_index", tidx, &xf);
                buf_hex_field(out, "body_offset", body_off, &xf);
                buf_hex_field(out, "body_size", bsize, &xf);
                buf_dec_field(out, "locals", nlocals, &xf);
                buf_ch(out, '}');
                emitted++;
            } else if (fidx >= cursor && emitted >= limit) {
                more = 1;
                next_cursor = fidx;
            }
            p = bend;
            didx++;
            if (more) break;
        }
        if (more) break;
    }
    buf_ch(out, ']');
    buf_dec_field(out, "imported_functions", imported_funcs, &f);
    buf_dec_field(out, "defined_functions", didx, &f);
    buf_dec_field(out, "functions_offset", cursor, &f);
    buf_dec_field(out, "functions_emitted", emitted, &f);
    buf_bool_field(out, "functions_more", more, &f);
    if (more) buf_dec_field(out, "next_cursor", next_cursor, &f);
    buf_ch(out, '}');
    fmt_close_map(map, sz);
    return AN_OK;
}
