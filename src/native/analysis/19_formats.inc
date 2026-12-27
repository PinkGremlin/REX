/* Archive (ar / thin ar) member scanning                                    */

#define AR_MAX_MEMBERS 4096u

typedef struct {
    int elf;
    int valid;
    uint16_t e_type;
    uint64_t sections;
    uint64_t functions;
    int debug_info;
    int debug_compressed;
    int has_symtab;
    int has_dwo;
} ArElfInfo;

static const char *elf_type_name_short(uint16_t t)
{
    switch (t) {
    case 1: return "ET_REL";
    case 2: return "ET_EXEC";
    case 3: return "ET_DYN";
    case 4: return "ET_CORE";
    default: return "ET_OTHER";
    }
}

static void ar_scan_elf_blob(const uint8_t *m, size_t sz, ArElfInfo *ei)
{
    memset(ei, 0, sizeof *ei);
    if (!m || sz < 64 || m[0] != 0x7f || m[1] != 'E' || m[2] != 'L' || m[3] != 'F')
        return;
    ei->elf = 1;
    if (m[4] != 2 || m[5] != 1 || m[6] != 1 || rex_rd16(m + 18) != 62)
        return;
    ei->valid = 1;
    ei->e_type = rex_rd16(m + 16);
    uint64_t shoff = rex_rd64(m + 40);
    uint16_t shentsize = rex_rd16(m + 58);
    uint16_t shnum = rex_rd16(m + 60);
    uint16_t shstrndx = rex_rd16(m + 62);
    if (shnum == 0 || shentsize != 64 || shoff > sz
        || (uint64_t)shnum * 64 > sz - shoff)
        return;
    const uint8_t *shstr = NULL;
    uint64_t shstrsz = 0;
    if (shstrndx && shstrndx < shnum) {
        const uint8_t *ss = m + shoff + (uint64_t)shstrndx * 64;
        uint64_t so = rex_rd64(ss + 24), sl = rex_rd64(ss + 32);
        if (rex_rd32(ss + 4) == 3 && so <= sz && sl <= sz - so) {
            shstr = m + so;
            shstrsz = sl;
        }
    }
    ei->sections = shnum;
    for (uint32_t i = 0; i < shnum; ++i) {
        const uint8_t *sh = m + shoff + (uint64_t)i * 64;
        uint32_t type = rex_rd32(sh + 4);
        uint64_t flags = rex_rd64(sh + 8);
        uint64_t off = rex_rd64(sh + 24);
        uint64_t size = rex_rd64(sh + 32);
        uint64_t entsize = rex_rd64(sh + 56);
        uint32_t name_off = rex_rd32(sh);
        const uint8_t *nm = NULL;
        size_t nl = 0;
        if (shstr && name_off < shstrsz) {
            const uint8_t *p = shstr + name_off;
            size_t rest = (size_t)(shstrsz - name_off);
            const uint8_t *nul = memchr(p, 0, rest);
            nl = nul ? (size_t)(nul - p) : rest;
            nm = p;
        }
        if (nm && nl >= 6 && memcmp(nm, ".debug", 6) == 0)
            ei->debug_info = 1;
        if (nm && nl >= 7 && memcmp(nm, ".zdebug", 7) == 0) {
            ei->debug_info = 1;
            ei->debug_compressed = 1;
        }
        if ((flags & 0x800u) && nm && nl >= 6 && memcmp(nm, ".debug", 6) == 0)
            ei->debug_compressed = 1;
        if (nm && nl >= 6 && memcmp(nm, ".dwo", 4) == 0)
            ei->has_dwo = 1;
        if (type == 2 || type == 11) {
            ei->has_symtab = 1;
            if (entsize == 24 && off <= sz && size <= sz - off) {
                uint64_t n = size / 24;
                if (n > 1000000) n = 1000000;
                for (uint64_t k = 0; k < n; ++k) {
                    const uint8_t *sp = m + off + k * 24;
                    uint8_t info = sp[4];
                    uint8_t ty = info & 15;
                    uint16_t shndx = rex_rd16(sp + 6);
                    if ((ty == 2 || ty == 10) && shndx != 0)
                        ei->functions++;
                }
            }
        }
    }
}

typedef struct {
    int coff;
    int valid;
    int import_object;
    int import_descriptor;
    uint16_t machine;
    uint32_t sections;
    uint32_t symbols;
    uint32_t functions;
    uint32_t undefined_symbols;
    uint64_t relocations;
    uint16_t import_machine;
    uint32_t import_ordinal;
    uint32_t import_type;
    uint32_t import_name_type;
    int import_has_name;
    int import_has_dll;
    char import_name[256];
    char import_dll[256];
} ArCoffInfo;

typedef struct {
    char name[512];
    char path[1024];
    uint64_t header_off;
    uint64_t data_off;
    uint64_t size;
    int external;
    int found;
    ArElfInfo elf;
    ArCoffInfo coff;
} ArMember;

static int ar_field_dec(const uint8_t *p, size_t n, uint64_t *out)
{
    size_t i = 0;
    while (i < n && (p[i] == ' ' || p[i] == '\t')) i++;
    if (i >= n) { *out = 0; return 0; }
    uint64_t v = 0;
    int any = 0;
    while (i < n && p[i] >= '0' && p[i] <= '9') {
        v = v * 10 + (uint64_t)(p[i] - '0');
        i++;
        any = 1;
    }
    if (!any) return 0;
    *out = v;
    return 1;
}

static void ar_member_name_trim(const uint8_t *raw, size_t raw_len, char *out,
                                size_t cap, int from_long)
{
    size_t n = raw_len;
    if (!from_long) {
        while (n > 0 && (raw[n - 1] == ' ' || raw[n - 1] == '\t')) n--;
        if (n > 0 && raw[n - 1] == '/')
            n--;
    } else {
        while (n > 0 && (raw[n - 1] == '\n' || raw[n - 1] == '/' ||
                         raw[n - 1] == ' ' || raw[n - 1] == '\r'))
            n--;
    }
    if (n >= cap) n = cap - 1;
    memcpy(out, raw, n);
    out[n] = 0;
}

static void ar_copy_cstr(const uint8_t *p, size_t n, size_t off,
                         char *out, size_t cap)
{
    out[0] = 0;
    if (!p || off >= n || !cap) return;
    size_t i = 0;
    while (off + i < n && p[off + i] && i + 1 < cap) {
        out[i] = (char)p[off + i];
        i++;
    }
    out[i] = 0;
}

static void ar_scan_coff_blob(const uint8_t *m, size_t sz, ArCoffInfo *ci)
{
    memset(ci, 0, sizeof *ci);
    if (!m || sz < 20) return;
    /* Short import library member (not a full COFF object). */
    if (rex_rd16(m) == 0 && rex_rd16(m + 2) == 0xffffu) {
        ci->import_object = 1;
        ci->import_machine = rex_rd16(m + 6);
        uint32_t data_sz = rex_rd32(m + 12);
        ci->import_ordinal = rex_rd16(m + 16);
        uint16_t nt = rex_rd16(m + 18);
        ci->import_type = nt & 3u;
        ci->import_name_type = (nt >> 2) & 7u;
        uint64_t pos = 20;
        uint64_t end = 20 + (uint64_t)data_sz;
        if (end > sz) end = sz;
        if (ci->import_name_type != 0 && pos < end) {
            size_t n = 0;
            while (pos + n < end && m[pos + n] && n + 1 < sizeof ci->import_name) n++;
            if (n && pos + n < end && !m[pos + n]) {
                ar_copy_cstr(m, (size_t)end, (size_t)pos, ci->import_name,
                             sizeof ci->import_name);
                ci->import_has_name = 1;
                pos += n + 1;
            } else if (n) {
                ar_copy_cstr(m, (size_t)end, (size_t)pos, ci->import_name,
                             sizeof ci->import_name);
                ci->import_has_name = 1;
                pos += n;
            }
        }
        if (pos < end) {
            ar_copy_cstr(m, (size_t)end, (size_t)pos, ci->import_dll,
                         sizeof ci->import_dll);
            ci->import_has_dll = ci->import_dll[0] != 0;
        }
        ci->valid = 1;
        return;
    }
    CoffInfo c;
    if (!coff_open(m, sz, &c)) return;
    ci->coff = ci->valid = 1;
    ci->machine = c.machine;
    ci->sections = c.nsecs;
    for (uint16_t i = 0; i < c.nsecs; ++i) {
        const uint8_t *sh = m + c.secoff + (uint64_t)i * 40;
        ci->relocations += rex_rd16(sh + 32);
    }
    if (!c.symptr || !c.nsyms) return;
    for (uint32_t i = 0; i < c.nsyms; ) {
        const uint8_t *sym = m + c.symptr + (uint64_t)i * 18;
        uint8_t aux = sym[17];
        uint16_t secnum = rex_rd16(sym + 12);
        uint16_t ty = rex_rd16(sym + 14);
        uint8_t cls = sym[16];
        if (cls != 3 && cls != 103) {
            const uint8_t *nm = NULL;
            size_t nl = 0;
            char tmp[16];
            if (coff_sym_name(&c, sym, &nm, &nl, tmp, sizeof tmp) && nm) {
                if (nl >= 17 && memcmp(nm, "__IMPORT_DESCRIPTOR", 19) == 0)
                    ci->import_descriptor = 1;
                if (nl >= 6 && memcmp(nm, "__imp_", 6) == 0)
                    ci->import_descriptor = 1;
            }
            ci->symbols++;
            if (secnum == 0 && cls == 2) ci->undefined_symbols++;
            if (secnum > 0 && secnum <= c.nsecs && (ty & 0x20)) ci->functions++;
        }
        i += 1u + aux;
    }
    (void)ci->coff;
}

static int ar_scan_member(ArMember *mem, const char *dir, size_t dir_len,
                          int thin)
{
    if (!thin) {
        if (mem->data_off > G.size || mem->size > G.size - mem->data_off)
            return 0;
        ar_scan_elf_blob(G.map + mem->data_off, (size_t)mem->size, &mem->elf);
        ar_scan_coff_blob(G.map + mem->data_off, (size_t)mem->size, &mem->coff);
        mem->found = 1;
        return 1;
    }
    if (mem->name[0] == '/') {
        snprintf(mem->path, sizeof mem->path, "%s", mem->name);
    } else if (dir_len + 1 + strlen(mem->name) < sizeof mem->path) {
        memcpy(mem->path, dir, dir_len);
        mem->path[dir_len] = '/';
        memcpy(mem->path + dir_len + 1, mem->name, strlen(mem->name) + 1);
    } else {
        return 0;
    }
    int fd = open(mem->path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0
        || (uint64_t)st.st_size > (256ull << 20)) {
        close(fd);
        return 0;
    }
    size_t fsz = (size_t)st.st_size;
    const uint8_t *m = mmap(NULL, fsz, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (m == MAP_FAILED)
        return 0;
    ar_scan_elf_blob(m, fsz, &mem->elf);
    ar_scan_coff_blob(m, fsz, &mem->coff);
    munmap((void *)m, fsz);
    mem->found = 1;
    return 1;
}

static int emit_ar_query(Buf *out, uint64_t cursor, uint64_t limit)
{
    if (limit == 0 || limit > 256)
        limit = 64;
    if (!G.map || G.size < 8)
        return AN_ERR_NOT_ELF;
    int thin = 0;
    if (memcmp(G.map, "!<arch>\n", 8) == 0)
        thin = 0;
    else if (memcmp(G.map, "!<thin>\n", 8) == 0)
        thin = 1;
    else
        return AN_ERR_NOT_ELF;
    char dir[1024];
    size_t dir_len = 0;
    for (size_t i = 0; i < G.path_len && G.path[i]; ++i)
        if (G.path[i] == '/') dir_len = i;
    if (dir_len == 0) {
        dir[0] = '.';
        dir[1] = 0;
        dir_len = 1;
    } else {
        if (dir_len >= sizeof dir) return AN_ERR_ARGS;
        memcpy(dir, G.path, dir_len);
        dir[dir_len] = 0;
    }
    const uint8_t *longnames = NULL;
    size_t longnames_len = 0;
    ArMember *members = calloc(AR_MAX_MEMBERS, sizeof *members);
    if (!members)
        return AN_ERR_OOM;
    size_t nmem = 0;
    uint64_t off = 8;
    int truncated = 0;
    int malformed = 0;
    while (off + 60 <= G.size && nmem < AR_MAX_MEMBERS) {
        const uint8_t *h = G.map + off;
        if (h[58] != '`' || h[59] != '\n') { malformed = 1; break; }
        uint64_t msize = 0;
        if (!ar_field_dec(h + 48, 10, &msize)) { malformed = 1; break; }
        char raw[17];
        memcpy(raw, h, 16);
        raw[16] = 0;
        size_t rlen = 16;
        while (rlen > 0 && raw[rlen - 1] == ' ') rlen--;
        int special = 0;
        char mname[512] = "";
        if (rlen == 1 && raw[0] == '/') {
            special = 1; /* GNU symbol table */
        } else if (rlen == 2 && raw[0] == '/' && raw[1] == '/') {
            special = 1;
            uint64_t data_off = off + 60;
            if (data_off <= G.size && msize <= G.size - data_off) {
                longnames = G.map + data_off;
                longnames_len = (size_t)msize;
            }
        } else if (rlen >= 2 && raw[0] == '/' && raw[1] >= '0' && raw[1] <= '9') {
            uint64_t loff = 0;
            if (ar_field_dec(h + 1, 15, &loff) && longnames && loff < longnames_len) {
                const uint8_t *p = longnames + loff;
                size_t rest = longnames_len - (size_t)loff;
                size_t n = 0;
                while (n < rest && p[n] != '\n' && p[n] != 0) n++;
                ar_member_name_trim(p, n, mname, sizeof mname, 1);
            }
        } else if (rlen >= 3 && raw[0] == '#' && raw[1] == '1' && raw[2] == '/') {
            uint64_t nl = 0;
            if (ar_field_dec(h + 3, 13, &nl) && nl < 512 && msize >= nl
                && off + 60 + nl <= G.size) {
                size_t n = (size_t)nl;
                while (n > 0 && h[60 + n - 1] == 0) n--;
                memcpy(mname, h + 60, n);
                mname[n] = 0;
                off += nl;
                msize -= nl;
            }
        } else {
            ar_member_name_trim((const uint8_t *)raw, rlen, mname, sizeof mname, 0);
        }
        if (special) {
            uint64_t data_len = thin ? msize : msize;
            uint64_t skip = 60 + ((data_len + 1) & ~1ull);
            if (skip > G.size - off) { malformed = 1; break; }
            off += skip;
            continue;
        }
        if (mname[0] == 0) { malformed = 1; break; }
        ArMember *mem = &members[nmem];
        mem->header_off = off;
        mem->data_off = off + 60;
        mem->size = msize;
        mem->external = thin;
        snprintf(mem->name, sizeof mem->name, "%s", mname);
        ar_scan_member(mem, dir, dir_len, thin);
        nmem++;
        if (thin) {
            off += 60;
        } else {
            uint64_t skip = 60 + ((msize + 1) & ~1ull);
            if (skip > G.size - off) { malformed = 1; break; }
            off += skip;
        }
    }
    if (off < G.size && nmem < AR_MAX_MEMBERS) {
        truncated = 1;
        if (off + 60 > G.size)
            malformed = 1;
    }
    uint64_t total = nmem;
    uint64_t start = cursor < total ? cursor : total;
    uint64_t end = start + limit;
    if (end > total) end = total;
    int has_more = end < total;
    uint64_t elf_members = 0, coff_members = 0, import_members = 0;
    for (uint64_t i = 0; i < total; ++i) {
        if (members[i].elf.elf) elf_members++;
        if (members[i].coff.valid) coff_members++;
        if (members[i].coff.import_object || members[i].coff.import_descriptor)
            import_members++;
    }
    buf_lit(out, "{\"schema_version\":1,\"format\":");
    buf_lit(out, thin ? "\"thin\"" : "\"ar\"");
    buf_lit(out, ",\"archive_kind\":");
    if (elf_members && (coff_members || import_members))
        buf_lit(out, "\"mixed\"");
    else if (coff_members || import_members)
        buf_lit(out, "\"coff\"");
    else if (elf_members)
        buf_lit(out, "\"elf\"");
    else
        buf_lit(out, "\"unknown\"");
    buf_lit(out, ",\"items\":[");
    for (uint64_t i = start; i < end; ++i) {
        const ArMember *m = &members[i];
        if (i > start) buf_ch(out, ',');
        buf_ch(out, '{');
        int f = 1;
        buf_dec_field(out, "index", i, &f);
        buf_str_field(out, "name", (const uint8_t *)m->name, strlen(m->name), &f);
        buf_hex_field(out, "member_offset", m->header_off, &f);
        buf_hex_field(out, "size", m->size, &f);
        buf_bool_field(out, "external", m->external, &f);
        buf_bool_field(out, "found", m->found, &f);
        if (m->external) {
            buf_key(out, "path", &f);
            buf_json_cstr(out, m->path, strlen(m->path));
        }
        buf_bool_field(out, "elf", m->elf.elf, &f);
        if (m->coff.valid) {
            if (m->coff.import_object) {
                buf_bool_field(out, "import_object", 1, &f);
                buf_key(out, "machine", &f);
                const char *cm = coff_machine_name(m->coff.import_machine);
                buf_json_cstr(out, cm, strlen(cm));
                buf_dec_field(out, "bits",
                              m->coff.import_machine == 0x8664
                              || m->coff.import_machine == 0xaa64 ? 64 : 32, &f);
                buf_dec_field(out, "import_ordinal", m->coff.import_ordinal, &f);
                static const char *const itypes[4] = {"code", "data", "const", "unknown"};
                static const char *const inames[4] = {
                    "ordinal", "name", "name_noprefix", "name_undecorate"
                };
                buf_key(out, "import_type", &f);
                const char *it = itypes[m->coff.import_type < 3 ? m->coff.import_type : 3];
                buf_json_cstr(out, it, strlen(it));
                buf_key(out, "import_name_type", &f);
                const char *intn = inames[m->coff.import_name_type < 4 ? m->coff.import_name_type : 0];
                buf_json_cstr(out, intn, strlen(intn));
                if (m->coff.import_has_name)
                    buf_str_field(out, "import_symbol",
                                  (const uint8_t *)m->coff.import_name,
                                  strlen(m->coff.import_name), &f);
                if (m->coff.import_has_dll)
                    buf_str_field(out, "import_dll",
                                  (const uint8_t *)m->coff.import_dll,
                                  strlen(m->coff.import_dll), &f);
            } else if (m->coff.coff) {
                buf_bool_field(out, "coff", 1, &f);
                buf_key(out, "machine", &f);
                const char *cm = coff_machine_name(m->coff.machine);
                buf_json_cstr(out, cm, strlen(cm));
                buf_dec_field(out, "bits",
                              m->coff.machine == 0x8664 || m->coff.machine == 0xaa64
                              ? 64 : 32, &f);
                buf_dec_field(out, "sections", m->coff.sections, &f);
                buf_dec_field(out, "symbols", m->coff.symbols, &f);
                buf_dec_field(out, "functions", m->coff.functions, &f);
                buf_dec_field(out, "undefined_symbols", m->coff.undefined_symbols, &f);
                buf_dec_field(out, "relocations", m->coff.relocations, &f);
                if (m->coff.import_descriptor)
                    buf_bool_field(out, "import_descriptor", 1, &f);
            }
        }
        if (m->elf.elf) {
            buf_bool_field(out, "valid", m->elf.valid, &f);
            if (m->elf.valid) {
                buf_key(out, "elf_type", &f);
                const char *et = elf_type_name_short(m->elf.e_type);
                buf_json_cstr(out, et, strlen(et));
                buf_key(out, "arch", &f);
                buf_json_cstr(out, "x86_64", 6);
                buf_dec_field(out, "sections", m->elf.sections, &f);
                buf_dec_field(out, "functions", m->elf.functions, &f);
                buf_bool_field(out, "debug_info", m->elf.debug_info, &f);
                if (m->elf.debug_compressed)
                    buf_bool_field(out, "debug_compressed", 1, &f);
                if (m->elf.has_dwo)
                    buf_bool_field(out, "has_dwo", 1, &f);
            }
        }
        buf_ch(out, '}');
    }
    buf_lit(out, "],\"count\":");
    buf_dec(out, total);
    buf_lit(out, ",\"elf_members\":");
    buf_dec(out, elf_members);
    buf_lit(out, ",\"coff_members\":");
    buf_dec(out, coff_members);
    buf_lit(out, ",\"import_library_members\":");
    buf_dec(out, import_members);
    buf_lit(out, ",\"stop_reason\":");
    buf_lit(out, has_more ? "\"page_limit\"" : malformed ? "\"malformed\"" : "\"end\"");
    if (has_more) {
        buf_lit(out, ",\"next_cursor\":");
        buf_hex_str(out, end);
    }
    buf_lit(out, ",\"truncated\":");
    buf_lit(out, malformed || truncated ? "true" : "false");
    if (malformed)
        buf_lit(out, ",\"malformed\":true");
    buf_ch(out, '}');
    free(members);
    return AN_OK;
}
