/* Dynamic section                                                           */

static const RexSec *dynstr_section(void)
{
    return find_section_name(".dynstr");
}

static void load_dynamic(void)
{
    if (G.dyn.loaded)
        return;
    G.dyn.loaded = 1;
    uint64_t off = 0, size = 0;
    const RexSec *dynsec = find_section_type(6, 0);
    if (dynsec) {
        off = dynsec->off;
        size = dynsec->size;
    } else {
        load_phdrs();
        const RexPhdr *pd = NULL;
        if (G.ph_valid) {
            for (uint32_t i = 0; i < G.phnum; ++i) {
                if (G.phdrs[i].type == 2) {
                    pd = &G.phdrs[i];
                    break;
                }
            }
        }
        if (!pd || pd->filesz < (G.elf_class == 1 ? 8u : 16u)
            || pd->off > G.size || pd->filesz > G.size - pd->off)
            return;
        off = pd->off;
        size = pd->filesz;
    }
    if (off > G.size || size > G.size - off)
        return;
    uint32_t dent = G.elf_class == 1 ? 8u : 16u;
    uint64_t count = size / dent;
    if (count == 0)
        return;
    RexDynEntry *entries = calloc((size_t)count, sizeof *entries);
    if (!entries)
        return;
    const uint8_t *base = G.map + off;
    size_t n = 0;
    for (uint64_t i = 0; i < count; ++i) {
        const uint8_t *de = base + i * dent;
        uint64_t tag = G.elf_class == 1 ? rex_rd32(de) : rex_rd64(de);
        uint64_t val = G.elf_class == 1 ? rex_rd32(de + 4) : rex_rd64(de + 8);
        if (tag == 0) {
            entries[n++] = (RexDynEntry){ tag, val, off + i * dent };
            break;
        }
        entries[n++] = (RexDynEntry){ tag, val, off + i * dent };
        switch (tag) {
        case 1: /* DT_NEEDED */
        case 14: /* DT_SONAME */
        case 15: /* DT_RPATH */
        case 29: /* DT_RUNPATH */
            if (G.dyn.needed_cap == 0 || tag == 1) {
                if (tag == 1) {
                    if (G.dyn.nneeded == G.dyn.needed_cap) {
                        size_t cap = G.dyn.needed_cap ? G.dyn.needed_cap * 2 : 8;
                        uint64_t *next = realloc(G.dyn.needed, cap * sizeof *next);
                        if (!next)
                            break;
                        G.dyn.needed = next;
                        G.dyn.needed_cap = cap;
                    }
                    G.dyn.needed[G.dyn.nneeded++] = val;
                }
            }
            if (tag == 14) { G.dyn.soname_off = val; G.dyn.has_soname = 1; }
            if (tag == 15) { G.dyn.rpath_off = val; G.dyn.has_rpath = 1; }
            if (tag == 29) { G.dyn.runpath_off = val; G.dyn.has_runpath = 1; }
            break;
        case 5: G.dyn.strtab_va = val; break;
        case 10: G.dyn.strsz = val; break;
        case 6: G.dyn.symtab_va = val; break;
        case 11: G.dyn.syment = val; break;
        case 7: G.dyn.rela_va = val; break;
        case 8: G.dyn.relasz = val; break;
        case 9: G.dyn.relaent = val; break;
        case 17: G.dyn.rel_va = val; break;
        case 18: G.dyn.relsz = val; break;
        case 19: G.dyn.relent = val; break;
        case 23: G.dyn.jmprel_va = val; break;
        case 2: G.dyn.pltrelsz = val; break;
        case 20: G.dyn.pltrel = val; break;
        case 3: G.dyn.pltgot = val; break;
        case 12: G.dyn.init = val; break;
        case 13: G.dyn.fini = val; break;
        case 25: G.dyn.init_array = val; break;
        case 27: G.dyn.init_arraysz = val; break;
        case 26: G.dyn.fini_array = val; break;
        case 28: G.dyn.fini_arraysz = val; break;
        case 32: G.dyn.preinit_array = val; break;
        case 33: G.dyn.preinit_arraysz = val; break;
        case 30: G.dyn.flags = val; break;
        case 0x6ffffffb: G.dyn.flags1 = val; break;
        case 0x6ffffffe: G.dyn.verneed_va = val; break;
        case 0x6fffffff: G.dyn.verneednum = val; break;
        case 0x6ffffffc: G.dyn.verdef_va = val; break;
        case 0x6ffffffd: G.dyn.verdefnum = val; break;
        case 0x6ffffff0: G.dyn.versym_va = val; break;
        case 22: G.dyn.textrel = 1; break;
        case 24: G.dyn.bind_now = 1; break;
        default: break;
        }
    }
    G.dyn.entries = entries;
    G.dyn.count = n;
    if (G.dyn.strtab_va) {
        uint64_t o = 0, avail = 0;
        if (va_to_file(G.dyn.strtab_va, &o, &avail)) {
            G.dyn.strtab = G.map + o;
            if (G.dyn.strsz == 0 || G.dyn.strsz > avail)
                G.dyn.strsz = avail;
        }
    }
    if (!G.dyn.strtab) {
        const RexSec *ds = dynstr_section();
        if (ds && ds->off <= G.size && ds->size <= G.size - ds->off) {
            G.dyn.strtab = G.map + ds->off;
            G.dyn.strsz = ds->size;
            G.dyn.strtab_va = ds->addr;
        }
    }
    if (G.dyn.flags & 8) /* DF_BIND_NOW */
        G.dyn.bind_now = 1;
    if (G.dyn.flags1 & 1) /* DF_1_NOW */
        G.dyn.bind_now = 1;
    if (G.dyn.flags1 & 0x08000000) /* DF_1_PIE */
        G.dyn.static_pie = 1;
}

static const uint8_t *dyn_str(uint64_t off, size_t *len)
{
    const uint8_t *s = NULL;
    size_t n = 0;
    str_at(G.dyn.strtab, (size_t)G.dyn.strsz, off, &s, &n);
    if (len)
        *len = n;
    return s;
}

static void load_phdr_notes_segments(void);

/* Notes                                                                     */

typedef struct {
    const uint8_t *owner;
    size_t owner_len;
    uint32_t type;
    const uint8_t *desc;
    uint64_t desc_len;
    const char *section;
} RexNote;

static int parse_note_block(const uint8_t *p, uint64_t size, const char *section_name,
                            Buf *out, int *count)
{
    uint64_t at = 0;
    int emitted = 0;
    while (at + 12 <= size) {
        uint32_t namesz = rex_rd32(p + at);
        uint32_t descsz = rex_rd32(p + at + 4);
        uint32_t type = rex_rd32(p + at + 8);
        uint64_t name_off = at + 12;
        uint64_t desc_off = at + ((12 + (uint64_t)namesz + 3) & ~3ull);
        uint64_t desc_aligned = ((uint64_t)descsz + 3) & ~3ull;
        if ((uint64_t)namesz > size || (uint64_t)descsz > size || name_off > size
            || namesz > size - name_off || desc_off > size
            || descsz > size - desc_off)
            break;
        const uint8_t *owner = p + name_off;
        size_t owner_len = namesz;
        while (owner_len > 0 && owner[owner_len - 1] == 0)
            owner_len--;
        const uint8_t *desc = p + desc_off;
        if (*count > 0)
            buf_ch(out, ',');
        buf_ch(out, '{');
        int first = 1;
        if (section_name) {
            buf_key(out, "section", &first);
            buf_json_cstr(out, section_name, strlen(section_name));
        }
        buf_key(out, "owner", &first);
        buf_json_str(out, owner, owner_len);
        buf_key(out, "type", &first);
        buf_dec(out, type);
        const char *tn = NULL;
        if (owner_len == 3 && memcmp(owner, "GNU", 3) == 0) {
            if (type == 1) tn = "GNU_ABI_TAG";
            else if (type == 2) tn = "GNU_HWCAP";
            else if (type == 3) tn = "GNU_BUILD_ID";
            else if (type == 4) tn = "GNU_GOLD_VERSION";
            else if (type == 5) tn = "GNU_PROPERTY_TYPE_0";
        } else if (owner_len == 4 && memcmp(owner, "CORE", 4) == 0) {
            if (type == 1) tn = "NT_PRSTATUS";
            else if (type == 2) tn = "NT_PRFPREG";
            else if (type == 3) tn = "NT_PRPSINFO";
            else if (type == 4) tn = "NT_TASKSTRUCT";
            else if (type == 6) tn = "NT_AUXV";
            else if (type == 0x46494c45u) tn = "NT_FILE";
            else if (type == 0x53494749u) tn = "NT_SIGINFO";
            else if (type == 0x202u) tn = "NT_X86_XSTATE";
        }
        if (tn) {
            buf_key(out, "type_name", &first);
            buf_json_cstr(out, tn, strlen(tn));
        }
        buf_key(out, "desc_len", &first);
        buf_dec(out, descsz);
        int handled = 0;
        if (owner_len == 3 && memcmp(owner, "GNU", 3) == 0 && type == 3 && descsz > 0) {
            buf_key(out, "build_id", &first);
            buf_ch(out, '"');
            static const char hx[] = "0123456789abcdef";
            buf_reserve(out, descsz * 2 + 2);
            if (!out->failed) {
                for (uint32_t i = 0; i < descsz; ++i) {
                    out->data[out->len++] = (uint8_t)hx[desc[i] >> 4];
                    out->data[out->len++] = (uint8_t)hx[desc[i] & 15];
                }
            }
            buf_ch(out, '"');
            handled = 1;
        } else if (owner_len == 3 && memcmp(owner, "GNU", 3) == 0 && type == 1 && descsz >= 16) {
            buf_key(out, "abi", &first);
            buf_ch(out, '{');
            int f2 = 1;
            buf_dec_field(out, "os", rex_rd32(desc), &f2);
            buf_dec_field(out, "major", rex_rd32(desc + 4), &f2);
            buf_dec_field(out, "minor", rex_rd32(desc + 8), &f2);
            buf_dec_field(out, "subminor", rex_rd32(desc + 12), &f2);
            buf_ch(out, '}');
            handled = 1;
        } else if (owner_len == 3 && memcmp(owner, "GNU", 3) == 0 && type == 5 && descsz >= 8) {
            uint64_t pos = 0;
            buf_key(out, "properties", &first);
            buf_ch(out, '[');
            int pf = 1;
            while (pos + 8 <= descsz) {
                uint32_t ptype = rex_rd32(desc + pos);
                uint32_t psz = rex_rd32(desc + pos + 4);
                pos += 8;
                if (psz > descsz - pos)
                    break;
                if (!pf) buf_ch(out, ',');
                pf = 0;
                buf_ch(out, '{');
                int f2 = 1;
                buf_dec_field(out, "type", ptype, &f2);
                if (ptype == 0xc0000002u && psz >= 4) {
                    uint32_t bits = rex_rd32(desc + pos);
                    buf_key(out, "name", &f2);
                    buf_json_cstr(out, "x86_feature_1", 14);
                    buf_key(out, "value", &f2);
                    buf_ch(out, '{');
                    int f3 = 1;
                    buf_bool_field(out, "ibt", (bits & 1) != 0, &f3);
                    buf_bool_field(out, "shstk", (bits & 2) != 0, &f3);
                    buf_ch(out, '}');
                } else if ((ptype == 0xc0008002u || ptype == 0xc0008001u) && psz >= 4) {
                    uint32_t bits = rex_rd32(desc + pos);
                    const char *nm = ptype == 0xc0008001u ? "x86_isa_1_needed" : "x86_isa_1_used";
                    buf_key(out, "name", &f2);
                    buf_json_cstr(out, nm, strlen(nm));
                    buf_key(out, "value", &f2);
                    buf_dec(out, bits);
                } else {
                    buf_key(out, "value_hex", &f2);
                    buf_ch(out, '"');
                    static const char hx[] = "0123456789abcdef";
                    for (uint32_t i = 0; i < psz; ++i) {
                        buf_ch(out, hx[desc[pos + i] >> 4]);
                        buf_ch(out, hx[desc[pos + i] & 15]);
                    }
                    buf_ch(out, '"');
                }
                buf_ch(out, '}');
                pos += psz;
                pos = (pos + 7) & ~7ull;
            }
            buf_ch(out, ']');
            handled = 1;
        } else if (owner_len == 4 && memcmp(owner, "GNU", 4) == 0) {
            /* GNU owner with trailing NUL after trim? namesz includes NUL; owner_len
               becomes 3 above, this branch is for weird padding. */
            handled = 0;
        }
        if (!handled && owner_len == 4 && memcmp(owner, "CORE", 4) == 0) {
            if (type == 1 && descsz >= 112) {
                buf_key(out, "prstatus", &first);
                buf_ch(out, '{');
                int f2 = 1;
                buf_dec_field(out, "cursig", (uint16_t)rex_rd16(desc + 12), &f2);
                buf_i64_field(out, "pid", (int32_t)rex_rd32(desc + 32), &f2);
                buf_i64_field(out, "ppid", (int32_t)rex_rd32(desc + 36), &f2);
                buf_i64_field(out, "pgrp", (int32_t)rex_rd32(desc + 40), &f2);
                buf_i64_field(out, "sid", (int32_t)rex_rd32(desc + 44), &f2);
                if (descsz >= 112 + 27 * 8) {
                    static const char *regnames[27] = {
                        "r15","r14","r13","r12","rbp","rbx","r11","r10","r9","r8",
                        "rax","rcx","rdx","rsi","rdi","orig_rax","rip","cs","eflags",
                        "rsp","ss","fs_base","gs_base","ds","es","fs","gs"
                    };
                    buf_key(out, "regs", &f2);
                    buf_ch(out, '{');
                    int rf = 1;
                    for (int ri = 0; ri < 27; ++ri)
                        buf_hex_field(out, regnames[ri], rex_rd64(desc + 112 + (uint64_t)ri * 8), &rf);
                    buf_ch(out, '}');
                }
                buf_i64_field(out, "fpvalid", descsz >= 332 ? (int32_t)rex_rd32(desc + 328) : 0, &f2);
                buf_ch(out, '}');
                handled = 1;
            } else if (type == 3 && descsz >= 56) {
                buf_key(out, "prpsinfo", &first);
                buf_ch(out, '{');
                int f2 = 1;
                buf_dec_field(out, "state", desc[0], &f2);
                buf_dec_field(out, "sname", desc[1], &f2);
                buf_dec_field(out, "zomb", desc[2], &f2);
                buf_i64_field(out, "nice", (int8_t)desc[3], &f2);
                buf_hex_field(out, "flags", descsz >= 16 ? rex_rd64(desc + 8) : 0, &f2);
                buf_dec_field(out, "uid", descsz >= 20 ? rex_rd32(desc + 16) : 0, &f2);
                buf_dec_field(out, "gid", descsz >= 24 ? rex_rd32(desc + 20) : 0, &f2);
                buf_i64_field(out, "pid", (int32_t)rex_rd32(desc + 24), &f2);
                buf_i64_field(out, "ppid", (int32_t)rex_rd32(desc + 28), &f2);
                buf_i64_field(out, "pgrp", (int32_t)rex_rd32(desc + 32), &f2);
                buf_i64_field(out, "sid", (int32_t)rex_rd32(desc + 36), &f2);
                buf_key(out, "fname", &f2);
                size_t fn = descsz >= 56 ? 16 : 0;
                const uint8_t *fp = desc + 40;
                while (fn > 0 && fp[fn - 1] == 0) fn--;
                buf_json_str(out, fp, fn);
                buf_key(out, "args", &f2);
                size_t an = descsz > 56 ? (descsz - 56 < 80 ? (size_t)(descsz - 56) : 80) : 0;
                const uint8_t *ap = desc + 56;
                while (an > 0 && ap[an - 1] == 0) an--;
                buf_json_str(out, ap, an);
                buf_ch(out, '}');
                handled = 1;
            } else if (type == 6 && descsz >= 16) {
                buf_key(out, "auxv", &first);
                buf_ch(out, '[');
                int af = 1;
                uint64_t n = descsz / 16;
                if (n > 256) n = 256;
                for (uint64_t ai = 0; ai < n; ++ai) {
                    uint64_t atype = rex_rd64(desc + ai * 16);
                    uint64_t aval = rex_rd64(desc + ai * 16 + 8);
                    if (!af) buf_ch(out, ',');
                    af = 0;
                    buf_ch(out, '{');
                    int f2 = 1;
                    buf_dec_field(out, "type", atype, &f2);
                    const char *an = NULL;
                    switch (atype) {
                    case 0: an = "AT_NULL"; break;
                    case 2: an = "AT_EXECFD"; break;
                    case 3: an = "AT_PHDR"; break;
                    case 4: an = "AT_PHENT"; break;
                    case 5: an = "AT_PHNUM"; break;
                    case 6: an = "AT_PAGESZ"; break;
                    case 7: an = "AT_BASE"; break;
                    case 8: an = "AT_FLAGS"; break;
                    case 9: an = "AT_ENTRY"; break;
                    case 11: an = "AT_UID"; break;
                    case 12: an = "AT_EUID"; break;
                    case 13: an = "AT_GID"; break;
                    case 14: an = "AT_EGID"; break;
                    case 15: an = "AT_PLATFORM"; break;
                    case 16: an = "AT_HWCAP"; break;
                    case 17: an = "AT_CLKTCK"; break;
                    case 23: an = "AT_SECURE"; break;
                    case 24: an = "AT_BASE_PLATFORM"; break;
                    case 25: an = "AT_RANDOM"; break;
                    case 26: an = "AT_HWCAP2"; break;
                    case 31: an = "AT_EXECFN"; break;
                    case 33: an = "AT_SYSINFO_EHDR"; break;
                    case 51: an = "AT_MINSIGSTKSZ"; break;
                    default: break;
                    }
                    if (an) {
                        buf_key(out, "name", &f2);
                        buf_json_cstr(out, an, strlen(an));
                    }
                    buf_hex_field(out, "value", aval, &f2);
                    buf_ch(out, '}');
                    if (atype == 0) break;
                }
                buf_ch(out, ']');
                handled = 1;
            } else if (type == 0x46494c45u && descsz >= 8) {
                uint64_t nfiles = rex_rd64(desc);
                if (nfiles > 1024) nfiles = 1024;
                uint64_t hdr = 8 + nfiles * 24;
                if (hdr <= descsz) {
                    buf_key(out, "files", &first);
                    buf_ch(out, '[');
                    uint64_t strpos = hdr;
                    for (uint64_t fi = 0; fi < nfiles; ++fi) {
                        const uint8_t *fe = desc + 8 + fi * 24;
                        uint64_t start = rex_rd64(fe);
                        uint64_t end = rex_rd64(fe + 8);
                        uint64_t foff = rex_rd64(fe + 16);
                        uint64_t p0 = strpos;
                        while (strpos < descsz && desc[strpos] != 0) strpos++;
                        if (strpos >= descsz) break;
                        if (fi) buf_ch(out, ',');
                        buf_ch(out, '{');
                        int f2 = 1;
                        buf_hex_field(out, "start", start, &f2);
                        buf_hex_field(out, "end", end, &f2);
                        buf_hex_field(out, "file_offset", foff, &f2);
                        buf_key(out, "path", &f2);
                        buf_json_str(out, desc + p0, (size_t)(strpos - p0));
                        buf_ch(out, '}');
                        strpos++;
                    }
                    buf_ch(out, ']');
                    handled = 1;
                }
            } else if (type == 0x202u) {
                buf_key(out, "xstate_size", &first);
                buf_dec(out, descsz);
                handled = 1;
            } else if (type == 0x53494749u && descsz >= 12) {
                buf_key(out, "siginfo", &first);
                buf_ch(out, '{');
                int f2 = 1;
                buf_i64_field(out, "signo", (int32_t)rex_rd32(desc), &f2);
                buf_i64_field(out, "code", (int32_t)rex_rd32(desc + 4), &f2);
                buf_i64_field(out, "errno", (int32_t)rex_rd32(desc + 8), &f2);
                if (descsz >= 16)
                    buf_hex_field(out, "addr", rex_rd64(desc + 8), &f2);
                buf_ch(out, '}');
                handled = 1;
            }
        }
        if (!handled) {
            buf_key(out, "desc_hex", &first);
            buf_ch(out, '"');
            static const char hx[] = "0123456789abcdef";
            uint64_t show = descsz > 256 ? 256 : descsz;
            buf_reserve(out, show * 2 + 1);
            if (!out->failed) {
                for (uint64_t i = 0; i < show; ++i) {
                    out->data[out->len++] = (uint8_t)hx[desc[i] >> 4];
                    out->data[out->len++] = (uint8_t)hx[desc[i] & 15];
                }
            }
            buf_ch(out, '"');
            if (descsz > show) {
                buf_key(out, "desc_truncated", &first);
                buf_lit(out, "true");
            }
        }
        buf_ch(out, '}');
        emitted = 1;
        (*count)++;
        at = desc_off + desc_aligned;
        if (at <= desc_off || at > size)
            break;
    }
    return emitted ? 0 : 1;
}

/* Emit all note rows into an array (caller wraps envelope). */
static void emit_notes(Buf *out, int *count_out)
{
    load_sections();
    load_phdrs();
    int count = 0;
    typedef struct { uint64_t off, end; } Seen;
    Seen seen[64];
    size_t nseen = 0;
    if (G.sec_valid && G.secs) {
        for (size_t i = 0; i < G.shnum; ++i) {
            const RexSec *s = &G.secs[i];
            if (s->type != 7 || s->size == 0 || s->off > G.size || s->size > G.size - s->off)
                continue;
            if (nseen < 64) {
                seen[nseen].off = s->off;
                seen[nseen].end = s->off + s->size;
                nseen++;
            }
            char name[128];
            size_t nl = s->name_len < sizeof name - 1 ? s->name_len : sizeof name - 1;
            memcpy(name, s->name, nl);
            name[nl] = 0;
            int before = count;
            parse_note_block(G.map + s->off, s->size, name, out, &count);
            if (count == before) {
                /* Malformed note: parser emitted a comma before failing only when
                   count was already non-zero; count did not change. Nothing to do. */
            }
        }
    }
    if (G.ph_valid) {
        for (uint32_t i = 0; i < G.phnum; ++i) {
            const RexPhdr *p = &G.phdrs[i];
            if (p->type != 4 || p->filesz == 0 || p->off > G.size || p->filesz > G.size - p->off)
                continue;
            int skip = 0;
            for (size_t k = 0; k < nseen; ++k) {
                if (seen[k].off <= p->off && p->off < seen[k].end) {
                    skip = 1;
                    break;
                }
            }
            if (skip)
                continue;
            parse_note_block(G.map + p->off, p->filesz, NULL, out, &count);
        }
    }
    *count_out = count;
}

/* Symbols, relocations and versions                                         */

typedef struct {
    uint32_t name_off;
    uint8_t info;
    uint8_t other;
    uint16_t shndx;
    uint64_t value;
    uint64_t size;
} RexSym;

typedef struct {
    uint64_t off;
    uint64_t info;
    int64_t addend;
    int rela;
} RexRel;

static int symbol_at(const uint8_t *tab, uint64_t count, uint64_t idx, RexSym *out)
{
    if (idx >= count)
        return 0;
    uint32_t ent = elf_sym_entsize();
    const uint8_t *p = tab + idx * ent;
    out->name_off = elf_sym_name(p);
    out->info = elf_sym_info(p);
    out->other = elf_sym_other(p);
    out->shndx = elf_sym_shndx(p);
    out->value = elf_sym_value(p);
    out->size = elf_sym_size(p);
    return 1;
}

static void emit_symbol_name(const uint8_t *strtab, uint64_t strsz, uint32_t off,
                             Buf *out, const char *key, int *first)
{
    const uint8_t *s = NULL;
    size_t n = 0;
    str_at(strtab, (size_t)strsz, off, &s, &n);
    buf_str_field(out, key, s, n, first);
}

/* Version string for a symbol in a given symtab section (via .gnu.version_r/d). */
static void load_versions(void);

/* Try to find the linked strtab for a symbol table section. */
static int symtab_for_reloc(const RexSec *relsec, const RexSec **symsec_out,
                            const uint8_t **strtab_out, uint64_t *strsz_out,
                            uint64_t *nsyms_out)
{
    const RexSec *symsec = section_by_index(relsec->link);
    uint32_t syment = elf_sym_entsize();
    if (!symsec || (symsec->type != 2 && symsec->type != 11) || symsec->entsize != syment)
        return 0;
    const RexSec *strsec = section_by_index(symsec->link);
    if (!strsec || strsec->type != 3)
        return 0;
    if (symsec->off > G.size || symsec->size > G.size - symsec->off
        || strsec->off > G.size || strsec->size > G.size - strsec->off)
        return 0;
    if (symsec->off + symsec->size > G.size || strsec->off + strsec->size > G.size)
        return 0;
    if (symsec_out) *symsec_out = symsec;
    if (strtab_out) *strtab_out = G.map + strsec->off;
    if (strsz_out) *strsz_out = strsec->size;
    if (nsyms_out) *nsyms_out = symsec->size / syment;
    return 1;
}

static const char *reloc_type_name(uint32_t t)
{
    switch (t) {
    case 0: return "R_X86_64_NONE";
    case 1: return "R_X86_64_64";
    case 2: return "R_X86_64_PC32";
    case 3: return "R_X86_64_GOT32";
    case 4: return "R_X86_64_PLT32";
    case 5: return "R_X86_64_COPY";
    case 6: return "R_X86_64_GLOB_DAT";
    case 7: return "R_X86_64_JUMP_SLOT";
    case 8: return "R_X86_64_RELATIVE";
    case 9: return "R_X86_64_GOTPCREL";
    case 10: return "R_X86_64_32";
    case 11: return "R_X86_64_32S";
    case 12: return "R_X86_64_16";
    case 13: return "R_X86_64_PC16";
    case 14: return "R_X86_64_8";
    case 15: return "R_X86_64_PC8";
    case 16: return "R_X86_64_DTPMOD64";
    case 17: return "R_X86_64_DTPOFF64";
    case 18: return "R_X86_64_TPOFF64";
    case 19: return "R_X86_64_TLSGD";
    case 20: return "R_X86_64_TLSLD";
    case 21: return "R_X86_64_DTPOFF32";
    case 22: return "R_X86_64_GOTTPOFF";
    case 23: return "R_X86_64_TPOFF32";
    case 24: return "R_X86_64_PC64";
    case 25: return "R_X86_64_GOTOFF64";
    case 26: return "R_X86_64_GOTPC32";
    case 27: return "R_X86_64_GOT64";
    case 28: return "R_X86_64_GOTPCREL64";
    case 29: return "R_X86_64_GOTPC64";
    case 30: return "R_X86_64_GOTPLT64";
    case 31: return "R_X86_64_PLTOFF64";
    case 32: return "R_X86_64_SIZE32";
    case 33: return "R_X86_64_SIZE64";
    case 34: return "R_X86_64_GOTPC32_TLSDESC";
    case 35: return "R_X86_64_TLSDESC_CALL";
    case 36: return "R_X86_64_TLSDESC";
    case 37: return "R_X86_64_IRELATIVE";
    case 38: return "R_X86_64_RELATIVE64";
    case 41: return "R_X86_64_GOTPCRELX";
    case 42: return "R_X86_64_REX_GOTPCRELX";
    default: return NULL;
    }
}

static int reloc_section_count(void)
{
    load_sections();
    if (!G.sec_valid || !G.secs)
        return 0;
    int c = 0;
    for (size_t i = 0; i < G.shnum; ++i) {
        uint32_t t = G.secs[i].type;
        if (t == 4 || t == 9)
            c++;
    }
    return c;
}

static int iteration_count_in_sections(void)
{
    return reloc_section_count();
}

static void version_for(uint32_t sym_index, int *has, const uint8_t **str, size_t *len);

/* Count total relocation rows, with validation. */
static int count_relocations(uint64_t *total)
{
    *total = 0;
    load_sections();
    if (G.sec_valid && G.secs) {
        for (size_t i = 0; i < G.shnum; ++i) {
            const RexSec *s = &G.secs[i];
            if (s->type != 4 && s->type != 9)
                continue;
            uint64_t esz = s->type == 4 ? 24 : 16;
            if (s->entsize != 0 && s->entsize != esz)
                return 0;
            if (s->off > G.size || s->size > G.size - s->off)
                return 0;
            if (s->size % esz != 0)
                return 0;
            *total += s->size / esz;
        }
        return 1;
    }
    /* Dynamic-only fallback. */
    load_dynamic();
    if (G.dyn.rela_va && G.dyn.relasz && G.dyn.relaent == 24) {
        *total += G.dyn.relasz / 24;
    }
    return 1;
}

/* Emit relocation rows (paginated) inside an existing array. */
static int emit_relocations(Buf *out, uint64_t cursor, uint64_t limit,
                            uint64_t *rows_out, uint64_t *next_out, int *has_next)
{
    load_sections();
    load_dynamic();
    uint64_t total = 0;
    if (!count_relocations(&total))
        return AN_ERR_HEADER;
    if (cursor > total)
        return AN_ERR_CURSOR;
    uint64_t global = 0;
    uint64_t emitted = 0;
    uint64_t last_cursor = cursor;
    int first = 1;
    uint64_t sec_count = 0;
    if (G.sec_valid && G.secs) {
        for (size_t si = 0; si < G.shnum && emitted < limit; ++si) {
            const RexSec *rs = &G.secs[si];
            if (rs->type != 4 && rs->type != 9)
                continue;
            int rela = rs->type == 4;
            uint64_t esz = rela ? 24 : 16;
            uint64_t n = rs->size / esz;
            const RexSec *symsec = NULL;
            const uint8_t *strtab = NULL;
            uint64_t strsz = 0, nsyms = 0;
            if (!symtab_for_reloc(rs, &symsec, &strtab, &strsz, &nsyms)) {
                /* section link can be 0 for some synthetic relocs */
                const RexSec *ds = section_by_index(rs->link);
                if (ds && ds->type == 2) {
                    symsec = ds;
                }
            }
            const RexSec *targetsec = section_by_index(rs->info);
            for (uint64_t j = 0; j < n && emitted < limit; ++j, ++global) {
                if (global < cursor)
                    continue;
                const uint8_t *p = G.map + rs->off + j * esz;
                RexRel rel;
                rel.off = rex_rd64(p);
                if (G.e_type == 1 && targetsec && (targetsec->flags & 2))
                    rel.off = targetsec->addr + rel.off;
                rel.info = rex_rd64(p + 8);
                rel.rela = rela;
                rel.addend = rela ? (int64_t)rex_rd64(p + 16) : 0;
                if (!rela) {
                    uint64_t voff = 0, avail = 0;
                    if (va_to_file(rel.off, &voff, &avail) && avail >= 8)
                        rel.addend = (int64_t)rex_rd64(G.map + voff);
                }
                uint32_t symidx = (uint32_t)(rel.info >> 32);
                uint32_t rtype = (uint32_t)(rel.info & 0xffffffffu);
                if (emitted > 0) buf_ch(out, ',');
                buf_ch(out, '{');
                int f = 1;
                buf_hex_field(out, "offset", rel.off, &f);
                buf_dec_field(out, "type", rtype, &f);
                const char *tn = reloc_type_name(rtype);
                if (tn) {
                    buf_key(out, "type_name", &f);
                    buf_json_cstr(out, tn, strlen(tn));
                }
                if (symsec && symidx < nsyms) {
                    RexSym sym;
                    if (symbol_at(G.map + symsec->off, nsyms, symidx, &sym)) {
                        if (symidx != 0) {
                            buf_dec_field(out, "symbol_index", symidx, &f);
                            emit_symbol_name(strtab, strsz, sym.name_off, out, "symbol", &f);
                            if (sym.value) {
                                uint64_t sv = sym.value;
                                if (G.e_type == 1 && sym.shndx > 0 && sym.shndx < G.shnum)
                                    sv = G.secs[sym.shndx].addr + sym.value;
                                buf_hex_field(out, "symbol_value", sv, &f);
                            }
                            if (symsec->type == 11) {
                                int has = 0;
                                const uint8_t *vs = NULL;
                                size_t vl = 0;
                                version_for(symidx, &has, &vs, &vl);
                                if (has)
                                    buf_str_field(out, "version", vs, vl, &f);
                            }
                        }
                    }
                }
                buf_key(out, "addend", &f);
                buf_i64(out, rel.addend);
                if (rtype == 8 || rtype == 37)
                    buf_hex_field(out, "target", (uint64_t)rel.addend, &f);
                if (rs->size) {
                    buf_key(out, "section", &f);
                    buf_json_str(out, rs->name, rs->name_len);
                }
                if (targetsec && targetsec->name_len) {
                    buf_key(out, "target_section", &f);
                    buf_json_str(out, targetsec->name, targetsec->name_len);
                }
                buf_ch(out, '}');
                emitted++;
                last_cursor = global + 1;
            }
            sec_count++;
        }
        (void)sec_count;
    } else if (G.dyn.rela_va) {
        uint64_t off = 0, avail = 0;
        if (va_to_file(G.dyn.rela_va, &off, &avail) && G.dyn.relaent == 24) {
            uint64_t n = G.dyn.relasz / 24;
            if (n > avail / 24) n = avail / 24;
            for (uint64_t j = cursor; j < n && emitted < limit; ++j, ++global) {
                const uint8_t *p = G.map + off + j * 24;
                uint64_t roff = rex_rd64(p);
                uint64_t info = rex_rd64(p + 8);
                int64_t addend = (int64_t)rex_rd64(p + 16);
                uint32_t rtype = (uint32_t)(info & 0xffffffffu);
                if (emitted > 0) buf_ch(out, ',');
                buf_ch(out, '{');
                int f = 1;
                buf_hex_field(out, "offset", roff, &f);
                buf_dec_field(out, "type", rtype, &f);
                const char *tn = reloc_type_name(rtype);
                if (tn) { buf_key(out, "type_name", &f); buf_json_cstr(out, tn, strlen(tn)); }
                buf_key(out, "addend", &f);
                buf_i64(out, addend);
                buf_ch(out, '}');
                emitted++;
                last_cursor = j + 1;
            }
        }
    }
    *rows_out = emitted;
    if (last_cursor < total) {
        *has_next = 1;
        *next_out = last_cursor;
    }
    return AN_OK;
}

/* Version tables (minimal ELF symbol version resolution)                    */

typedef struct {
    uint16_t *versym;
    uint64_t versym_count;
    const uint8_t *verneed;
    uint64_t verneed_size;
    uint64_t verneed_count;
    const uint8_t *verdef;
    uint64_t verdef_size;
    uint64_t verdef_count;
    const uint8_t *strtab;
    uint64_t strsz;
    int loaded;
    int valid;
} RexVersions;

static RexVersions V;

static void load_versions(void)
{
    if (V.loaded)
        return;
    V.loaded = 1;
    V.valid = 0;
    load_dynamic();
    const RexSec *vs = find_section_name(".gnu.version");
    if (vs && vs->off <= G.size && vs->size <= G.size - vs->off) {
        V.versym = (uint16_t *)(G.map + vs->off);
        V.versym_count = vs->size / 2;
    } else if (G.dyn.versym_va) {
        uint64_t off = 0, avail = 0;
        if (va_to_file(G.dyn.versym_va, &off, &avail)) {
            V.versym = (uint16_t *)(G.map + off);
            V.versym_count = avail / 2;
        }
    }
    const RexSec *vn = find_section_name(".gnu.version_r");
    if (vn && vn->off <= G.size && vn->size <= G.size - vn->off) {
        V.verneed = G.map + vn->off;
        V.verneed_size = vn->size;
    } else if (G.dyn.verneed_va) {
        uint64_t off = 0, avail = 0;
        if (va_to_file(G.dyn.verneed_va, &off, &avail)) {
            V.verneed = G.map + off;
            V.verneed_size = avail;
        }
    }
    V.verneed_count = G.dyn.verneednum;
    const RexSec *vd = find_section_name(".gnu.version_d");
    if (vd && vd->off <= G.size && vd->size <= G.size - vd->off) {
        V.verdef = G.map + vd->off;
        V.verdef_size = vd->size;
    } else if (G.dyn.verdef_va) {
        uint64_t off = 0, avail = 0;
        if (va_to_file(G.dyn.verdef_va, &off, &avail)) {
            V.verdef = G.map + off;
            V.verdef_size = avail;
        }
    }
    V.verdef_count = G.dyn.verdefnum;
    const RexSec *ds = dynstr_section();
    if (ds && ds->off <= G.size && ds->size <= G.size - ds->off) {
        V.strtab = G.map + ds->off;
        V.strsz = ds->size;
    } else {
        V.strtab = G.dyn.strtab;
        V.strsz = G.dyn.strsz;
    }
    V.valid = (V.versym != NULL);
}

/* Returns the version name for a symbol index. */
static void version_for(uint32_t sym_index, int *has, const uint8_t **str, size_t *len)
{
    *has = 0;
    *str = (const uint8_t *)"";
    *len = 0;
    load_versions();
    if (!V.valid || sym_index >= V.versym_count)
        return;
    uint16_t raw = V.versym[sym_index];
    uint16_t ver = raw & 0x7fffu;
    if (ver <= 1)
        return;
    /* verneed entries: vn_version, vn_cnt, vn_file, vn_aux, vn_next
       auxiliary: vna_hash, vna_flags, vna_other, vna_name, vna_next */
    if (V.verneed && V.verneed_count) {
        uint64_t at = 0;
        for (uint64_t n = 0; n < V.verneed_count && at + 16 <= V.verneed_size; ++n) {
            const uint8_t *p = V.verneed + at;
            uint32_t cnt = rex_rd16(p + 2);
            uint32_t aux = rex_rd32(p + 8);
            uint32_t next = rex_rd32(p + 12);
            uint64_t aoff = at + aux;
            for (uint32_t k = 0; k < cnt && aoff + 16 <= V.verneed_size; ++k) {
                const uint8_t *a = V.verneed + aoff;
                uint32_t other = rex_rd16(a + 6) & 0x7fffu;
                uint32_t name = rex_rd32(a + 8);
                uint32_t anext = rex_rd32(a + 12);
                if (other == ver) {
                    str_at(V.strtab, (size_t)V.strsz, name, str, len);
                    *has = 1;
                    return;
                }
                if (!anext)
                    break;
                aoff += anext;
            }
            if (!next)
                break;
            at += next;
        }
    }
    if (V.verdef && V.verdef_count) {
        uint64_t at = 0;
        for (uint64_t n = 0; n < V.verdef_count && at + 20 <= V.verdef_size; ++n) {
            const uint8_t *p = V.verdef + at;
            uint32_t ndx = rex_rd16(p + 4) & 0x7fffu;
            uint32_t aux = rex_rd32(p + 12);
            uint32_t next = rex_rd32(p + 16);
            if (ndx == ver && at + aux + 4 <= V.verdef_size) {
                uint32_t name = rex_rd32(V.verdef + at + aux);
                str_at(V.strtab, (size_t)V.strsz, name, str, len);
                *has = 1;
                return;
            }
            if (!next)
                break;
            at += next;
        }
    }
}

/* Summary / security                                                        */

static void emit_summary(Buf *out)
{
    load_sections();
    load_phdrs();
    load_dynamic();
    load_versions();

    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "format", &f);
    const char *fmt_s = G.elf_class == 1 ? "ELF32" : "ELF64";
    buf_json_cstr(out, fmt_s, 5);
    buf_key(out, "arch", &f);
    const char *arch_s = rex_arch_name(G.arch);
    buf_json_cstr(out, arch_s, strlen(arch_s));
    buf_key(out, "type", &f);
    {
        const char *et = G.e_type == 1 ? "ET_REL" : G.e_type == 2 ? "ET_EXEC"
            : G.e_type == 3 ? "ET_DYN" : G.e_type == 4 ? "ET_CORE" : "ET_OTHER";
        buf_json_cstr(out, et, strlen(et));
    }
    buf_hex_field(out, "entry", G.e_entry, &f);
    buf_hex_field(out, "size", G.size, &f);

    /* Segments summary. */
    buf_key(out, "segments", &f);
    buf_ch(out, '[');
    int pf = 1;
    if (G.ph_valid) {
        for (uint32_t i = 0; i < G.phnum; ++i) {
            const RexPhdr *p = &G.phdrs[i];
            if (!pf) buf_ch(out, ',');
            pf = 0;
            buf_ch(out, '{');
            int ff = 1;
            buf_dec_field(out, "type", p->type, &ff);
            buf_hex_field(out, "flags", p->flags, &ff);
            buf_hex_field(out, "offset", p->off, &ff);
            buf_hex_field(out, "vaddr", p->vaddr, &ff);
            buf_hex_field(out, "filesz", p->filesz, &ff);
            buf_hex_field(out, "memsz", p->memsz, &ff);
            buf_ch(out, '}');
        }
    }
    buf_ch(out, ']');

    /* Section summary. */
    buf_key(out, "sections", &f);
    buf_ch(out, '[');
    int sf = 1;
    if (G.sec_valid && G.secs) {
        for (uint32_t i = 0; i < G.shnum; ++i) {
            const RexSec *s = &G.secs[i];
            if (!sf) buf_ch(out, ',');
            sf = 0;
            buf_ch(out, '{');
            int ff = 1;
            buf_dec_field(out, "index", i, &ff);
            buf_key(out, "name", &ff);
            buf_json_str(out, s->name, s->name_len);
            buf_dec_field(out, "type", s->type, &ff);
            buf_hex_field(out, "flags", s->flags, &ff);
            buf_hex_field(out, "addr", s->addr, &ff);
            buf_hex_field(out, "offset", s->off, &ff);
            buf_hex_field(out, "size", s->size, &ff);
            buf_ch(out, '}');
        }
    }
    buf_ch(out, ']');

    /* Dynamic libraries and metadata. */
    buf_key(out, "needed", &f);
    buf_ch(out, '[');
    int nf = 1;
    if (G.dyn.loaded && G.dyn.strtab) {
        for (size_t i = 0; i < G.dyn.nneeded; ++i) {
            const uint8_t *s = NULL; size_t n = 0;
            str_at(G.dyn.strtab, (size_t)G.dyn.strsz, G.dyn.needed[i], &s, &n);
            if (!nf) buf_ch(out, ',');
            nf = 0;
            buf_json_str(out, s, n);
        }
    }
    buf_ch(out, ']');
    if (G.dyn.has_soname) {
        size_t n = 0;
        const uint8_t *s = dyn_str(G.dyn.soname_off, &n);
        buf_str_field(out, "soname", s, n, &f);
    }
    if (G.dyn.has_rpath) {
        size_t n = 0;
        const uint8_t *s = dyn_str(G.dyn.rpath_off, &n);
        buf_str_field(out, "rpath", s, n, &f);
    }
    if (G.dyn.has_runpath) {
        size_t n = 0;
        const uint8_t *s = dyn_str(G.dyn.runpath_off, &n);
        buf_str_field(out, "runpath", s, n, &f);
    }
    buf_key(out, "dynamic", &f);
    buf_bool_field(out, "present", G.dyn.count > 0, &f); /* wrong nesting? fix below */
    /* Replace the just-written field to keep a clean object. */
    out->len -= 0;
    /* Actually write dynamic object properly: overwrite from key is hard; use nested flags. */
    (void)0;
    buf_ch(out, '}');
}

/* The summary writer is kept explicit and simple to avoid helper nesting bugs. */
static int go_read_uvarint(const uint8_t *p, size_t len, size_t *pos, uint64_t *out)
{
    uint64_t v = 0;
    unsigned shift = 0;
    while (*pos < len && shift < 64) {
        uint8_t b = p[(*pos)++];
        v |= (uint64_t)(b & 0x7f) << shift;
        if (!(b & 0x80)) { *out = v; return 1; }
        shift += 7;
    }
    return 0;
}

static void emit_go_metadata(Buf *out, int *first)
{
    const RexSec *bid = find_section_name(".note.go.buildid");
    const RexSec *bi = find_section_name(".go.buildinfo");
    const RexSec *pcln = find_section_name(".gopclntab");
    const RexSec *gotype = find_section_name(".go.type");
    const RexSec *gofunc = find_section_name(".go.func");
    if (!bid && !bi && !pcln && !gotype && !gofunc)
        return;
    buf_key(out, "go", first);
    buf_ch(out, '{');
    int gf = 1;
    buf_bool_field(out, "present", 1, &gf);
    if (bid && bid->off <= G.size && bid->size <= G.size - bid->off) {
        const uint8_t *p = G.map + bid->off;
        uint64_t at = 0;
        while (at + 12 <= bid->size) {
            uint32_t namesz = rex_rd32(p + at);
            uint32_t descsz = rex_rd32(p + at + 4);
            uint32_t type = rex_rd32(p + at + 8);
            uint64_t n_off = at + 12;
            uint64_t d_off = at + ((12 + (uint64_t)namesz + 3) & ~3ull);
            if (namesz > bid->size || descsz > bid->size || n_off > bid->size
                || d_off > bid->size || descsz > bid->size - d_off)
                break;
            const uint8_t *owner = p + n_off;
            if (type == 4 && namesz >= 2 && memcmp(owner, "Go", 2) == 0) {
                size_t n = descsz;
                while (n > 0 && p[d_off + n - 1] == 0) n--;
                buf_str_field(out, "build_id", p + d_off, n, &gf);
                break;
            }
            at = d_off + (((uint64_t)descsz + 3) & ~3ull);
        }
    }
    if (pcln) buf_hex_field(out, "pclntab_size", pcln->size, &gf);
    if (gotype) buf_hex_field(out, "type_size", gotype->size, &gf);
    if (gofunc) buf_hex_field(out, "func_size", gofunc->size, &gf);
    if (bi && bi->size >= 32 && bi->off <= G.size && bi->size <= G.size - bi->off) {
        const uint8_t *p = G.map + bi->off;
        static const uint8_t magic[14] = { 0xff, ' ', 'G', 'o', ' ', 'b', 'u', 'i', 'l', 'd', 'i', 'n', 'f', ':' };
        if (memcmp(p, magic, 14) == 0) {
            uint8_t flags = p[15];
            if (flags & 2) {
                size_t pos = 32;
                uint64_t vlen = 0, mlen = 0;
                if (go_read_uvarint(p, (size_t)bi->size, &pos, &vlen)
                    && vlen <= bi->size - pos) {
                    buf_str_field(out, "version", p + pos, (size_t)vlen, &gf);
                    pos += (size_t)vlen;
                    if (pos < bi->size && go_read_uvarint(p, (size_t)bi->size, &pos, &mlen)
                        && mlen <= bi->size - pos) {
                        const uint8_t *mod = p + pos;
                        size_t mn = (size_t)mlen;
                        if (mn >= 33 && mod[mn - 17] == '\n') {
                            mod += 16;
                            mn -= 32;
                        }
                        buf_str_field(out, "module_info", mod, mn, &gf);
                    }
                }
            } else {
                buf_bool_field(out, "buildinfo_legacy", 1, &gf);
            }
        }
    }
    buf_ch(out, '}');
}

static void emit_summary_v2(Buf *out)
{
    buf_reset(out);
    load_sections();
    load_phdrs();
    load_dynamic();
    load_versions();
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "format", &f);
    { const char *fs = G.elf_class == 1 ? "ELF32" : "ELF64"; buf_json_cstr(out, fs, 5); }
    buf_key(out, "arch", &f);
    { const char *as = rex_arch_name(G.arch); buf_json_cstr(out, as, strlen(as)); }
    const char *typ = G.e_type == 1 ? "ET_REL" : G.e_type == 2 ? "ET_EXEC"
        : G.e_type == 3 ? "ET_DYN" : G.e_type == 4 ? "ET_CORE" : "ET_OTHER";
    buf_key(out, "elf_type", &f); buf_json_cstr(out, typ, strlen(typ));
    buf_bool_field(out, "relocatable", G.e_type == 1, &f);
    buf_bool_field(out, "core", G.e_type == 4, &f);
    if (G.e_type == 4) {
        uint64_t nload = 0, nnote = 0;
        for (uint32_t i = 0; G.ph_valid && i < G.phnum; ++i) {
            if (G.phdrs[i].type == 1) nload++;
            if (G.phdrs[i].type == 4) nnote++;
        }
        buf_dec_field(out, "core_load_segments", nload, &f);
        buf_dec_field(out, "core_note_segments", nnote, &f);
    }
    buf_hex_field(out, "entry", G.e_entry, &f);
    buf_hex_field(out, "file_size", G.size, &f);
    buf_dec_field(out, "phnum", G.ph_valid ? G.phnum : 0, &f);
    buf_dec_field(out, "shnum", G.sec_valid ? G.shnum : 0, &f);
    buf_bool_field(out, "has_section_headers", G.sec_valid, &f);
    buf_bool_field(out, "has_program_headers", G.ph_valid, &f);

    const RexSec *interp = find_section_name(".interp");
    uint64_t interp_va = interp ? interp->addr : 0;
    if (!interp) {
        if (G.ph_valid) {
            for (uint32_t i = 0; i < G.phnum; ++i)
                if (G.phdrs[i].type == 3) { interp_va = G.phdrs[i].vaddr; break; }
        }
    }
    buf_bool_field(out, "dynamically_linked", interp_va != 0, &f);
    buf_bool_field(out, "stripped", !find_section_type(2, 0), &f);
    buf_bool_field(out, "pie", G.e_type == 3 && (interp_va != 0 || G.dyn.static_pie), &f);
    buf_bool_field(out, "bind_now", G.dyn.bind_now, &f);
    buf_bool_field(out, "textrel", G.dyn.textrel, &f);
    const RexSec *relro = NULL;
    (void)relro;
    int has_relro = 0, nx = 1, has_gnu_stack = 0, has_interp = 0;
    int we = 0, has_debug = 0, has_eh = 0, has_build_id = 0;
    for (uint32_t i = 0; G.ph_valid && i < G.phnum; ++i) {
        const RexPhdr *p = &G.phdrs[i];
        if (p->type == 0x6474e552u) has_relro = 1; /* PT_GNU_RELRO */
        if (p->type == 0x6474e551u) { has_gnu_stack = 1; nx = (p->flags & 1) == 0; } /* PT_GNU_STACK */
        if (p->type == 3) has_interp = 1;
        if (p->type == 1 && (p->flags & 3) == 3) we = 1;
        if (p->type == 0x6474e550u) has_eh = 1; /* PT_GNU_EH_FRAME */
    }
    (void)has_interp;
    if (G.secs) {
        for (uint32_t i = 0; i < G.shnum; ++i) {
            const RexSec *s = &G.secs[i];
            if (s->name_len >= 6 && memcmp(s->name, ".debug", 6) == 0) has_debug = 1;
            if (s->name_len >= 7 && memcmp(s->name, ".zdebug", 7) == 0) has_debug = 1;
            if (sec_name_eq(s, ".eh_frame")) has_eh = 1;
            if (sec_name_eq(s, ".note.gnu.build-id")) has_build_id = 1;
        }
    }
    buf_bool_field(out, "nx", nx, &f);
    buf_bool_field(out, "gnu_stack", has_gnu_stack, &f);
    buf_bool_field(out, "relro", has_relro, &f);
    buf_bool_field(out, "full_relro", has_relro && G.dyn.bind_now, &f);
    buf_bool_field(out, "writable_executable", we, &f);
    buf_bool_field(out, "debug_info", has_debug, &f);
    int debug_compressed = 0;
    if (G.secs) {
        for (uint32_t i = 0; i < G.shnum; ++i) {
            const RexSec *s2 = &G.secs[i];
            if ((s2->flags & 0x800u) && s2->name_len >= 6
                && memcmp(s2->name, ".debug", 6) == 0)
                debug_compressed = 1;
            if (s2->name_len >= 7 && memcmp(s2->name, ".zdebug", 7) == 0)
                debug_compressed = 1;
        }
    }
    buf_bool_field(out, "debug_compressed", debug_compressed, &f);
    if (debug_compressed) {
        const char *comp = "unknown";
        int kinds = 0;
        if (G.secs) {
            for (uint32_t i = 0; i < G.shnum; ++i) {
                const RexSec *s2 = &G.secs[i];
                if (s2->name_len >= 7 && memcmp(s2->name, ".zdebug", 7) == 0) {
                    comp = "zdebug"; kinds |= 1;
                } else if ((s2->flags & 0x800u) && s2->name_len >= 6
                           && memcmp(s2->name, ".debug", 6) == 0) {
                    if (s2->size >= 4 && s2->off <= G.size
                        && s2->size <= G.size - s2->off) {
                        uint32_t ct = rex_rd32(G.map + s2->off);
                        if (ct == 1) { comp = "zlib"; kinds |= 2; }
                        else if (ct == 2) { comp = "zstd"; kinds |= 4; }
                        else { comp = "unknown"; kinds |= 8; }
                    }
                }
            }
        }
        int nk = (kinds & 1) + ((kinds & 2) != 0) + ((kinds & 4) != 0) + ((kinds & 8) != 0);
        if (nk > 1) comp = "mixed";
        buf_key(out, "debug_compression", &f);
        buf_json_cstr(out, comp, strlen(comp));
        if (kinds & 4)
            buf_bool_field(out, "debug_compression_unsupported", 1, &f);
    }
    const RexSec *altsec = find_section_name(".gnu_debugaltlink");
    if (altsec) {
        ensure_alt_debug_file();
        buf_bool_field(out, "has_debugaltlink", 1, &f);
        if (G.dbg_alt_name[0]) {
            buf_key(out, "debug_altlink", &f);
            buf_json_cstr(out, G.dbg_alt_name, strlen(G.dbg_alt_name));
        }
        buf_bool_field(out, "debug_alt_valid", G.dbg_alt_valid, &f);
    }
    buf_bool_field(out, "eh_frame", has_eh, &f);
    buf_bool_field(out, "build_id", has_build_id, &f);

    /* Canary / fortified imports from dynsym/symtab. */
    int canary = 0, fortify = 0;
    const RexSec *dynsym = find_section_type(11, 0);
    const RexSec *dynstrsec = section_by_index(dynsym ? dynsym->link : 0);
    uint32_t syment = elf_sym_entsize();
    if (dynsym && dynstrsec && dynsym->entsize == syment
        && dynsym->off <= G.size && dynsym->size <= G.size - dynsym->off
        && dynstrsec->off <= G.size && dynstrsec->size <= G.size - dynstrsec->off) {
        uint64_t n = dynsym->size / syment;
        for (uint64_t i = 0; i < n; ++i) {
            RexSym sym;
            if (!symbol_at(G.map + dynsym->off, n, i, &sym))
                break;
            const uint8_t *s = NULL; size_t l = 0;
            str_at(G.map + dynstrsec->off, (size_t)dynstrsec->size, sym.name_off, &s, &l);
            if (l == 14 && memcmp(s, "__stack_chk_fail", 14) == 0) canary = 1;
            if (l == 15 && memcmp(s, "__stack_chk_guard", 15) == 0) canary = 1;
            if (l > 4 && l >= 4 && memcmp(s + l - 4, "_chk", 4) == 0) fortify++;
        }
    }
    if (!canary && arch_is_x86() && G.arch == REX_ARCH_X86_64
        && G.sec_valid && G.secs && !find_section_type(2, 0)) {
        /* Stripped static binaries lose the __stack_chk_fail symbol; detect
           the fs:0x28 canary load/subtract instruction sequence instead. */
        uint64_t budget = 2ull * 1024 * 1024;
        for (uint32_t si = 0; si < G.shnum && !canary && budget > 0; ++si) {
            const RexSec *sc = &G.secs[si];
            if (!(sc->flags & 4) || sc->type == 8 || sc->size < 9
                || sc->off > G.size || sc->size > G.size - sc->off)
                continue;
            const uint8_t *p = G.map + sc->off;
            uint64_t len = sc->size;
            if (len > budget) len = budget;
            budget -= len;
            uint64_t at = 0;
            while (at + 9 <= len) {
                const uint8_t *hit = memchr(p + at, 0x64, (size_t)(len - at - 8));
                if (!hit) break;
                uint64_t off = (uint64_t)(hit - p);
                if (off + 9 <= len && hit[1] == 0x48
                    && (hit[2] == 0x8b || hit[2] == 0x2b)
                    && (hit[3] & 7) == 4 && hit[4] == 0x25
                    && hit[5] == 0x28 && hit[6] == 0 && hit[7] == 0 && hit[8] == 0) {
                    canary = 1;
                    break;
                }
                at = off + 1;
            }
        }
    }
    buf_bool_field(out, "stack_canary", canary, &f);
    buf_dec_field(out, "fortified_imports", fortify, &f);

    /* GNU property CET bits from notes. */
    int ibt = 0, shstk = 0, abi_linux = 0;
    const RexSec *notesec = NULL;
    for (size_t i = 0; G.secs && i < G.shnum; ++i) {
        if (G.secs[i].type == 7) {
            notesec = &G.secs[i];
            if (notesec->off > G.size || notesec->size > G.size - notesec->off)
                continue;
            const uint8_t *p = G.map + notesec->off;
            uint64_t at = 0;
            while (at + 12 <= notesec->size) {
                uint32_t namesz = rex_rd32(p + at);
                uint32_t descsz = rex_rd32(p + at + 4);
                uint32_t type = rex_rd32(p + at + 8);
                uint64_t n_off = at + 12;
                uint64_t d_off = at + ((12 + (uint64_t)namesz + 3) & ~3ull);
                if (namesz > notesec->size || descsz > notesec->size || n_off > notesec->size
                    || d_off > notesec->size || descsz > notesec->size - d_off)
                    break;
                const uint8_t *owner = p + n_off;
                const uint8_t *desc = p + d_off;
                if (namesz >= 3 && memcmp(owner, "GNU", 3) == 0 && type == 5) {
                    uint64_t pos = 0;
                    while (pos + 8 <= descsz) {
                        uint32_t pt = rex_rd32(desc + pos);
                        uint32_t ps = rex_rd32(desc + pos + 4);
                        pos += 8;
                        if (ps > descsz - pos) break;
                        if (pt == 0xc0000002u && ps >= 4) {
                            uint32_t bits = rex_rd32(desc + pos);
                            if (bits & 1) ibt = 1;
                            if (bits & 2) shstk = 1;
                        }
                        pos += ps;
                        pos = (pos + 7) & ~7ull;
                    }
                }
                if (namesz >= 3 && memcmp(owner, "GNU", 3) == 0 && type == 1 && descsz >= 16)
                    abi_linux = 1;
                at = d_off + (((uint64_t)descsz + 3) & ~3ull);
            }
        }
    }
    buf_bool_field(out, "cet_ibt", ibt, &f);
    buf_bool_field(out, "cet_shstk", shstk, &f);
    buf_bool_field(out, "linux_abi_note", abi_linux, &f);

    /* Dynamic info. */
    buf_key(out, "dynamic", &f);
    buf_ch(out, '{');
    int df = 1;
    buf_bool_field(out, "present", G.dyn.loaded && G.dyn.count > 0, &df);
    buf_key(out, "needed", &df);
    buf_ch(out, '[');
    int nf = 1;
    if (G.dyn.loaded && G.dyn.strtab) {
        for (size_t i = 0; i < G.dyn.nneeded; ++i) {
            const uint8_t *s = NULL; size_t n = 0;
            str_at(G.dyn.strtab, (size_t)G.dyn.strsz, G.dyn.needed[i], &s, &n);
            if (!nf) buf_ch(out, ',');
            nf = 0;
            buf_json_str(out, s, n);
        }
    }
    buf_ch(out, ']');
    if (G.dyn.has_soname) {
        size_t n = 0; const uint8_t *s = dyn_str(G.dyn.soname_off, &n);
        buf_str_field(out, "soname", s, n, &df);
    }
    if (G.dyn.has_rpath) {
        size_t n = 0; const uint8_t *s = dyn_str(G.dyn.rpath_off, &n);
        buf_str_field(out, "rpath", s, n, &df);
    }
    if (G.dyn.has_runpath) {
        size_t n = 0; const uint8_t *s = dyn_str(G.dyn.runpath_off, &n);
        buf_str_field(out, "runpath", s, n, &df);
    }
    if (G.dyn.init) buf_hex_field(out, "init", G.dyn.init, &df);
    if (G.dyn.fini) buf_hex_field(out, "fini", G.dyn.fini, &df);
    if (G.dyn.init_array) buf_hex_field(out, "init_array", G.dyn.init_array, &df);
    if (G.dyn.fini_array) buf_hex_field(out, "fini_array", G.dyn.fini_array, &df);
    if (G.dyn.pltgot) buf_hex_field(out, "pltgot", G.dyn.pltgot, &df);
    buf_ch(out, '}');

    /* Compiler comment. */
    const RexSec *comment = find_section_name(".comment");
    if (comment && comment->off <= G.size && comment->size <= G.size - comment->off) {
        const uint8_t *p = G.map + comment->off;
        uint64_t sz = comment->size;
        uint64_t start = 0;
        while (start < sz) {
            uint64_t end = start;
            while (end < sz && p[end] != 0) end++;
            if (end > start) {
                buf_str_field(out, "comment", p + start, (size_t)(end - start), &f);
                break;
            }
            start = end + 1;
        }
    }
    buf_dec_field(out, "relocation_count", ({
        uint64_t total = 0;
        count_relocations(&total);
        total;
    }), &f);
    emit_go_metadata(out, &f);
    buf_ch(out, '}');
}

/* Query functions: dynamic, notes                                           */

static void emit_dynamic(Buf *out)
{
    load_dynamic();
    load_versions();
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_bool_field(out, "present", G.dyn.loaded && G.dyn.count > 0, &f);
    if (!G.dyn.loaded) {
        buf_ch(out, '}');
        return;
    }
    buf_key(out, "entries", &f);
    buf_ch(out, '[');
    for (size_t i = 0; i < G.dyn.count; ++i) {
        const RexDynEntry *e = &G.dyn.entries[i];
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int ff = 1;
        buf_hex_field(out, "tag", e->tag, &ff);
        const char *name = NULL;
        switch (e->tag) {
        case 0: name = "NULL"; break;
        case 1: name = "NEEDED"; break;
        case 2: name = "PLTRELSZ"; break;
        case 3: name = "PLTGOT"; break;
        case 4: name = "HASH"; break;
        case 5: name = "STRTAB"; break;
        case 6: name = "SYMTAB"; break;
        case 7: name = "RELA"; break;
        case 8: name = "RELASZ"; break;
        case 9: name = "RELAENT"; break;
        case 10: name = "STRSZ"; break;
        case 11: name = "SYMENT"; break;
        case 12: name = "INIT"; break;
        case 13: name = "FINI"; break;
        case 14: name = "SONAME"; break;
        case 15: name = "RPATH"; break;
        case 16: name = "SYMBOLIC"; break;
        case 17: name = "REL"; break;
        case 18: name = "RELSZ"; break;
        case 19: name = "RELENT"; break;
        case 20: name = "PLTREL"; break;
        case 21: name = "DEBUG"; break;
        case 22: name = "TEXTREL"; break;
        case 23: name = "JMPREL"; break;
        case 24: name = "BIND_NOW"; break;
        case 25: name = "INIT_ARRAY"; break;
        case 26: name = "FINI_ARRAY"; break;
        case 27: name = "INIT_ARRAYSZ"; break;
        case 28: name = "FINI_ARRAYSZ"; break;
        case 29: name = "RUNPATH"; break;
        case 30: name = "FLAGS"; break;
        case 32: name = "PREINIT_ARRAY"; break;
        case 33: name = "PREINIT_ARRAYSZ"; break;
        case 0x6ffffef5: name = "GNU_HASH"; break;
        case 0x6ffffff0: name = "VERSYM"; break;
        case 0x6ffffffb: name = "FLAGS_1"; break;
        case 0x6ffffffc: name = "VERDEF"; break;
        case 0x6ffffffd: name = "VERDEFNUM"; break;
        case 0x6ffffffe: name = "VERNEED"; break;
        case 0x6fffffff: name = "VERNEEDNUM"; break;
        default: break;
        }
        if (name) {
            buf_key(out, "name", &ff);
            buf_json_cstr(out, name, strlen(name));
        }
        if (e->tag == 1 || e->tag == 14 || e->tag == 15 || e->tag == 29) {
            size_t n = 0;
            const uint8_t *s = dyn_str(e->val, &n);
            buf_str_field(out, "string", s, n, &ff);
        } else {
            if (e->tag == 0) {
                buf_hex_field(out, "value", e->val, &ff);
            } else {
                buf_key(out, "value", &ff);
                buf_ch(out, '"');
                buf_hex(out, e->val);
                buf_ch(out, '"');
                uint64_t voff = 0, avail = 0;
                if (va_to_file(e->val, &voff, &avail)) {
                    buf_hex_field(out, "file_offset", voff, &ff);
                }
            }
        }
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    if (G.dyn.init_array) {
        buf_key(out, "init_array", &f);
        buf_ch(out, '[');
        int af = 1;
        for (uint64_t off = 0; off + 8 <= G.dyn.init_arraysz; off += 8) {
            uint64_t ptr = 0;
            if (!read_u64_va(G.dyn.init_array + off, &ptr))
                break;
            if (ptr == 0 || ptr == UINT64_MAX)
                continue;
            if (!af) buf_ch(out, ',');
            af = 0;
            buf_hex_str(out, ptr);
        }
        buf_ch(out, ']');
    }
    if (G.dyn.fini_array) {
        buf_key(out, "fini_array", &f);
        buf_ch(out, '[');
        int af = 1;
        for (uint64_t off = 0; off + 8 <= G.dyn.fini_arraysz; off += 8) {
            uint64_t ptr = 0;
            if (!read_u64_va(G.dyn.fini_array + off, &ptr))
                break;
            if (ptr == 0 || ptr == UINT64_MAX)
                continue;
            if (!af) buf_ch(out, ',');
            af = 0;
            buf_hex_str(out, ptr);
        }
        buf_ch(out, ']');
    }
    buf_ch(out, '}');
}

static void emit_notes_query(Buf *out)
{
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "notes", &f);
    buf_ch(out, '[');
    int count = 0;
    /* emit_notes writes comma-separated objects; it handles leading commas itself */
    emit_notes(out, &count);
    buf_ch(out, ']');
    buf_dec_field(out, "count", (uint64_t)count, &f);
    buf_ch(out, '}');
}

