/* Mach-O format-native uniform query support (thin/fat, 32/64, LE/BE). */

typedef struct {
    uint32_t cpu;
    uint32_t cpusubtype;
    uint64_t offset;
    uint64_t size;
} FmtFatSlice;

typedef struct {
    char name[17];
    uint64_t vmaddr, vmsize, fileoff, filesize;
    uint32_t nsects;
    uint32_t initprot, maxprot, flags;
} FmtMachSeg;

typedef struct {
    char sect[17];
    char seg[17];
    uint64_t addr, size;
    uint32_t offset, align, reloff, nreloc, flags, reserved1, reserved2;
} FmtMachSec;

typedef struct {
    const uint8_t *name;
    size_t name_len;
    uint32_t cmd;
    uint32_t timestamp;
    uint32_t current_version;
    uint32_t compat_version;
    uint32_t ordinal;
    int is_id;
} FmtMachDylib;

typedef struct {
    uint32_t cmd;
    uint32_t size;
} FmtMachCmd;

typedef struct {
    const uint8_t *map;
    size_t map_sz;
    int fat;
    uint32_t fat_count;
    FmtFatSlice fat_slices[32];
    const uint8_t *base;
    size_t len;
    uint64_t slice_offset;
    uint64_t slice_size;
    MachHdr h;
    FmtMachSeg segs[64];
    size_t nsegs;
    FmtMachSec secs[512];
    size_t nsecs;
    FmtMachDylib dylibs[128];
    size_t ndylibs;
    FmtMachCmd cmds[256];
    size_t ncmds;
    uint64_t entryoff;
    int have_main;
    uint64_t text_vm;
    uint64_t text_fileoff;
    uint64_t text_sec_addr;
    uint64_t text_sec_size;
    int have_text;
    uint64_t symoff, nsyms, stroff, strsize;
    int have_symtab;
    uint64_t extrel_off, extrel_count, locrel_off, locrel_count;
    uint64_t fnstarts_off, fnstarts_size;
    uint64_t bind_off, bind_size, weak_off, weak_size, lazy_off, lazy_size;
    uint64_t export_off, export_size;
    uint64_t trie_off, trie_size;
    uint64_t chained_off, chained_size;
    uint64_t rebase_off, rebase_size;
    uint64_t code_sig_off, code_sig_size;
    int have_codesig;
    uint32_t enc_off, enc_size, enc_id;
    int have_enc;
    uint32_t build_platform, build_minos, build_sdk, build_ntools;
    int have_build;
    uint32_t minver_platform, minver_minos, minver_sdk;
    int have_minver;
    uint64_t source_version;
    int have_source;
    char uuid[33];
    int have_uuid;
    const uint8_t *dylinker;
    size_t dylinker_len;
    const uint8_t *rpath;
    size_t rpath_len;
} FmtMach;

static inline uint32_t fmt_mach_u32(const MachHdr *h, const uint8_t *p)
{
    return h->be ? fmt_rd32be(p) : rex_rd32(p);
}

static inline uint64_t fmt_mach_u64(const MachHdr *h, const uint8_t *p)
{
    return h->be ? fmt_rd64be(p) : rex_rd64(p);
}

static const char *fmt_mach_cmd_name(uint32_t cmd)
{
    uint32_t base = cmd & 0x7fffffffu;
    if (cmd & 0x80000000u) {
        switch (base) {
        case 0x22: return "LC_DYLD_INFO_ONLY";
        case 0x18: return "LC_LOAD_WEAK_DYLIB";
        case 0x1c: return "LC_RPATH";
        case 0x1f: return "LC_REEXPORT_DYLIB";
        case 0x23: return "LC_LOAD_UPWARD_DYLIB";
        case 0x28: return "LC_MAIN";
        case 0x2b: return "LC_SOURCE_VERSION";
        case 0x33: return "LC_DYLD_EXPORTS_TRIE";
        case 0x34: return "LC_DYLD_CHAINED_FIXUPS";
        default: break;
        }
    }
    switch (cmd) {
    case 0x01: return "LC_SEGMENT";
    case 0x02: return "LC_SYMTAB";
    case 0x03: return "LC_SYMSEG";
    case 0x04: return "LC_THREAD";
    case 0x05: return "LC_UNIXTHREAD";
    case 0x06: return "LC_LOADFVMLIB";
    case 0x07: return "LC_IDFVMLIB";
    case 0x08: return "LC_IDENT";
    case 0x09: return "LC_FVMFILE";
    case 0x0a: return "LC_PREPAGE";
    case 0x0b: return "LC_DYSYMTAB";
    case 0x0c: return "LC_LOAD_DYLIB";
    case 0x0d: return "LC_ID_DYLIB";
    case 0x0e: return "LC_LOAD_DYLINKER";
    case 0x0f: return "LC_ID_DYLINKER";
    case 0x10: return "LC_PREBOUND_DYLIB";
    case 0x11: return "LC_ROUTINES";
    case 0x12: return "LC_SUB_FRAMEWORK";
    case 0x13: return "LC_SUB_UMBRELLA";
    case 0x14: return "LC_SUB_CLIENT";
    case 0x15: return "LC_SUB_LIBRARY";
    case 0x16: return "LC_TWOLEVEL_HINTS";
    case 0x17: return "LC_PREBIND_CKSUM";
    case 0x18: return "LC_LOAD_WEAK_DYLIB";
    case 0x19: return "LC_SEGMENT_64";
    case 0x1a: return "LC_ROUTINES_64";
    case 0x1b: return "LC_UUID";
    case 0x1c: return "LC_RPATH";
    case 0x1d: return "LC_CODE_SIGNATURE";
    case 0x1e: return "LC_SEGMENT_SPLIT_INFO";
    case 0x1f: return "LC_REEXPORT_DYLIB";
    case 0x20: return "LC_LAZY_LOAD_DYLIB";
    case 0x21: return "LC_ENCRYPTION_INFO";
    case 0x22: return "LC_DYLD_INFO";
    case 0x23: return "LC_LOAD_UPWARD_DYLIB";
    case 0x24: return "LC_VERSION_MIN_MACOSX";
    case 0x25: return "LC_VERSION_MIN_IPHONEOS";
    case 0x26: return "LC_FUNCTION_STARTS";
    case 0x27: return "LC_DYLD_ENVIRONMENT";
    case 0x28: return "LC_MAIN";
    case 0x29: return "LC_DATA_IN_CODE";
    case 0x2a: return "LC_SOURCE_VERSION";
    case 0x2b: return "LC_DYLIB_CODE_SIGN_DRS";
    case 0x2c: return "LC_ENCRYPTION_INFO_64";
    case 0x2d: return "LC_LINKER_OPTION";
    case 0x2e: return "LC_LINKER_OPTIMIZATION_HINT";
    case 0x2f: return "LC_VERSION_MIN_TVOS";
    case 0x30: return "LC_VERSION_MIN_WATCHOS";
    case 0x31: return "LC_NOTE";
    case 0x32: return "LC_BUILD_VERSION";
    case 0x33: return "LC_DYLD_EXPORTS_TRIE";
    case 0x34: return "LC_DYLD_CHAINED_FIXUPS";
    default: return "LC_UNKNOWN";
    }
}

static int fmt_mach_parse(const uint8_t *map, size_t sz, FmtMach *mf)
{
    memset(mf, 0, sizeof *mf);
    mf->map = map;
    mf->map_sz = sz;
    const uint8_t *base = map;
    size_t len = sz;
    uint64_t slice_off = 0;
    if (macho_is_fat(map, sz)) {
        mf->fat = 1;
        int be = map[0] == 0xca && map[1] == 0xfe;
        int is64 = map[3] == 0xbf || map[0] == 0xbf;
        uint32_t n = be ? fmt_rd32be(map + 4) : rex_rd32(map + 4);
        if (!n || n > 32 || 8ull + (uint64_t)n * (is64 ? 32 : 20) > sz)
            return 0;
        mf->fat_count = n;
        for (uint32_t i = 0; i < n; ++i) {
            const uint8_t *ae = map + 8 + (uint64_t)i * (is64 ? 32 : 20);
            uint32_t cpu = be ? fmt_rd32be(ae) : rex_rd32(ae);
            uint32_t sub = be ? fmt_rd32be(ae + 4) : rex_rd32(ae + 4);
            uint64_t off = is64
                ? (be ? fmt_rd64be(ae + 8) : rex_rd64(ae + 8))
                : (be ? fmt_rd32be(ae + 8) : rex_rd32(ae + 8));
            uint64_t slen = is64
                ? (be ? fmt_rd64be(ae + 16) : rex_rd64(ae + 16))
                : (be ? fmt_rd32be(ae + 12) : rex_rd32(ae + 12));
            if (off > sz || slen > sz - off)
                return 0;
            mf->fat_slices[i].cpu = cpu;
            mf->fat_slices[i].cpusubtype = sub;
            mf->fat_slices[i].offset = off;
            mf->fat_slices[i].size = slen;
        }
        slice_off = mf->fat_slices[0].offset;
        len = (size_t)mf->fat_slices[0].size;
        base = map + slice_off;
    }
    if (!mach_parse_hdr(base, len, &mf->h))
        return 0;
    mf->base = base;
    mf->len = len;
    mf->slice_offset = slice_off;
    mf->slice_size = len;
    MachHdr *h = &mf->h;
    uint64_t pos = h->is64 ? 32 : 28;
    uint64_t end = pos + h->sizeofcmds;
    if (end > len || h->ncmds > 65536)
        return 0;
    for (uint32_t ci = 0; ci < h->ncmds && pos + 8 <= end; ++ci) {
        uint32_t cmd = fmt_mach_u32(h, base + pos);
        uint32_t cmdsz = fmt_mach_u32(h, base + pos + 4);
        if (cmdsz < 8 || cmdsz > end - pos)
            return 0;
        const uint8_t *cp = base + pos;
        if (mf->ncmds < 256) {
            mf->cmds[mf->ncmds].cmd = cmd;
            mf->cmds[mf->ncmds].size = cmdsz;
            mf->ncmds++;
        }
        if ((cmd == 0x19 && h->is64 && cmdsz >= 72)
            || (cmd == 0x01 && !h->is64 && cmdsz >= 56)) {
            char segname[17];
            size_t nl = 0;
            while (nl < 16 && cp[8 + nl]) nl++;
            memcpy(segname, cp + 8, nl);
            segname[nl] = 0;
            uint64_t vmaddr, vmsize, fileoff, filesize;
            uint32_t nsects, maxprot, initprot, flags;
            size_t so, ss;
            if (h->is64) {
                vmaddr = fmt_mach_u64(h, cp + 24);
                vmsize = fmt_mach_u64(h, cp + 32);
                fileoff = fmt_mach_u64(h, cp + 40);
                filesize = fmt_mach_u64(h, cp + 48);
                maxprot = fmt_mach_u32(h, cp + 56);
                initprot = fmt_mach_u32(h, cp + 60);
                nsects = fmt_mach_u32(h, cp + 64);
                flags = fmt_mach_u32(h, cp + 68);
                so = 72; ss = 80;
            } else {
                vmaddr = fmt_mach_u32(h, cp + 24);
                vmsize = fmt_mach_u32(h, cp + 28);
                fileoff = fmt_mach_u32(h, cp + 32);
                filesize = fmt_mach_u32(h, cp + 36);
                maxprot = fmt_mach_u32(h, cp + 40);
                initprot = fmt_mach_u32(h, cp + 44);
                nsects = fmt_mach_u32(h, cp + 48);
                flags = fmt_mach_u32(h, cp + 52);
                so = 56; ss = 68;
            }
            if (nl == 6 && memcmp(cp + 8, "__TEXT", 6) == 0) {
                mf->text_vm = vmaddr;
                mf->text_fileoff = fileoff;
                mf->have_text = 1;
            }
            if (mf->nsegs < 64) {
                FmtMachSeg *sg = &mf->segs[mf->nsegs++];
                memcpy(sg->name, segname, nl + 1);
                sg->vmaddr = vmaddr;
                sg->vmsize = vmsize;
                sg->fileoff = fileoff;
                sg->filesize = filesize;
                sg->nsects = nsects;
                sg->initprot = initprot;
                sg->maxprot = maxprot;
                sg->flags = flags;
            }
            for (uint32_t si = 0; si < nsects && mf->nsecs < 512; ++si) {
                if ((uint64_t)so + (uint64_t)(si + 1) * ss > cmdsz)
                    break;
                const uint8_t *sp = cp + so + (size_t)si * ss;
                FmtMachSec *sec = &mf->secs[mf->nsecs++];
                memset(sec, 0, sizeof *sec);
                size_t sl = 0, gl = 0;
                while (sl < 16 && sp[sl]) sl++;
                while (gl < 16 && sp[16 + gl]) gl++;
                memcpy(sec->sect, sp, sl);
                sec->sect[sl] = 0;
                memcpy(sec->seg, sp + 16, gl);
                sec->seg[gl] = 0;
                if (h->is64) {
                    sec->addr = fmt_mach_u64(h, sp + 32);
                    sec->size = fmt_mach_u64(h, sp + 40);
                    sec->offset = fmt_mach_u32(h, sp + 48);
                    sec->align = fmt_mach_u32(h, sp + 52);
                    sec->reloff = fmt_mach_u32(h, sp + 56);
                    sec->nreloc = fmt_mach_u32(h, sp + 60);
                    sec->flags = fmt_mach_u32(h, sp + 64);
                    sec->reserved1 = fmt_mach_u32(h, sp + 68);
                    sec->reserved2 = fmt_mach_u32(h, sp + 72);
                } else {
                    sec->addr = fmt_mach_u32(h, sp + 32);
                    sec->size = fmt_mach_u32(h, sp + 36);
                    sec->offset = fmt_mach_u32(h, sp + 40);
                    sec->align = fmt_mach_u32(h, sp + 44);
                    sec->reloff = fmt_mach_u32(h, sp + 48);
                    sec->nreloc = fmt_mach_u32(h, sp + 52);
                    sec->flags = fmt_mach_u32(h, sp + 56);
                    sec->reserved1 = fmt_mach_u32(h, sp + 60);
                    sec->reserved2 = fmt_mach_u32(h, sp + 64);
                }
                if (mf->have_text && strcmp(sec->seg, "__TEXT") == 0
                    && strcmp(sec->sect, "__text") == 0 && !mf->text_sec_size) {
                    mf->text_sec_addr = sec->addr;
                    mf->text_sec_size = sec->size;
                }
            }
        } else if (cmd == 0x02 && cmdsz >= 24) {
            mf->symoff = fmt_mach_u32(h, cp + 8);
            mf->nsyms = fmt_mach_u32(h, cp + 12);
            mf->stroff = fmt_mach_u32(h, cp + 16);
            mf->strsize = fmt_mach_u32(h, cp + 20);
            mf->have_symtab = 1;
        } else if (cmd == 0x0b && cmdsz >= 80) {
            mf->extrel_off = fmt_mach_u32(h, cp + 64);
            mf->extrel_count = fmt_mach_u32(h, cp + 68);
            mf->locrel_off = fmt_mach_u32(h, cp + 72);
            mf->locrel_count = fmt_mach_u32(h, cp + 76);
        } else if (cmd == 0x80000028u && cmdsz >= 24) {
            mf->entryoff = fmt_mach_u64(h, cp + 8);
            mf->have_main = 1;
        } else if (cmd == 0x1b && cmdsz >= 24) {
            static const char hx[] = "0123456789abcdef";
            int gp = 0;
            for (int b = 0; b < 16; ++b) {
                mf->uuid[gp++] = hx[cp[8 + b] >> 4];
                mf->uuid[gp++] = hx[cp[8 + b] & 15];
            }
            mf->uuid[gp] = 0;
            mf->have_uuid = 1;
        } else if (cmd == 0x1d && cmdsz >= 16) {
            mf->code_sig_off = fmt_mach_u32(h, cp + 8);
            mf->code_sig_size = fmt_mach_u32(h, cp + 12);
            mf->have_codesig = 1;
        } else if (cmd == 0x26 && cmdsz >= 16) {
            mf->fnstarts_off = fmt_mach_u32(h, cp + 8);
            mf->fnstarts_size = fmt_mach_u32(h, cp + 12);
        } else if ((cmd == 0x22 || cmd == 0x80000022u) && cmdsz >= 48) {
            mf->rebase_off = fmt_mach_u32(h, cp + 8);
            mf->rebase_size = fmt_mach_u32(h, cp + 12);
            mf->bind_off = fmt_mach_u32(h, cp + 16);
            mf->bind_size = fmt_mach_u32(h, cp + 20);
            mf->weak_off = fmt_mach_u32(h, cp + 24);
            mf->weak_size = fmt_mach_u32(h, cp + 28);
            mf->lazy_off = fmt_mach_u32(h, cp + 32);
            mf->lazy_size = fmt_mach_u32(h, cp + 36);
            mf->export_off = fmt_mach_u32(h, cp + 40);
            mf->export_size = fmt_mach_u32(h, cp + 44);
        } else if (cmd == 0x80000033u && cmdsz >= 16) {
            mf->trie_off = fmt_mach_u32(h, cp + 8);
            mf->trie_size = fmt_mach_u32(h, cp + 12);
        } else if (cmd == 0x80000034u && cmdsz >= 16) {
            mf->chained_off = fmt_mach_u32(h, cp + 8);
            mf->chained_size = fmt_mach_u32(h, cp + 12);
        } else if (cmd == 0x32 && cmdsz >= 24) {
            mf->build_platform = fmt_mach_u32(h, cp + 8);
            mf->build_minos = fmt_mach_u32(h, cp + 12);
            mf->build_sdk = fmt_mach_u32(h, cp + 16);
            mf->build_ntools = fmt_mach_u32(h, cp + 20);
            mf->have_build = 1;
        } else if ((cmd == 0x24 || cmd == 0x25 || cmd == 0x2f || cmd == 0x30)
                   && cmdsz >= 16) {
            mf->minver_platform = cmd == 0x24 ? 1 : cmd == 0x25 ? 2
                                : cmd == 0x2f ? 3 : 4;
            mf->minver_minos = fmt_mach_u32(h, cp + 8);
            mf->minver_sdk = fmt_mach_u32(h, cp + 12);
            mf->have_minver = 1;
        } else if (cmd == 0x2a && cmdsz >= 16) {
            mf->source_version = fmt_mach_u64(h, cp + 8);
            mf->have_source = 1;
        } else if ((cmd == 0x21 && cmdsz >= 20) || (cmd == 0x2c && cmdsz >= 24)) {
            mf->enc_off = fmt_mach_u32(h, cp + 8);
            mf->enc_size = fmt_mach_u32(h, cp + 12);
            mf->enc_id = fmt_mach_u32(h, cp + 16);
            mf->have_enc = 1;
        } else if (cmd == 0x0e && cmdsz >= 12) {
            uint32_t no = fmt_mach_u32(h, cp + 8);
            if (no >= 12 && no < cmdsz) {
                size_t nl = 0, maxl = cmdsz - no;
                while (nl < maxl && cp[no + nl]) nl++;
                if (nl) {
                    mf->dylinker = cp + no;
                    mf->dylinker_len = nl;
                }
            }
        } else if (cmd == 0x8000001cu && cmdsz >= 12) {
            uint32_t no = fmt_mach_u32(h, cp + 8);
            if (no >= 12 && no < cmdsz) {
                size_t nl = 0, maxl = cmdsz - no;
                while (nl < maxl && cp[no + nl]) nl++;
                if (nl) {
                    mf->rpath = cp + no;
                    mf->rpath_len = nl;
                }
            }
        } else if (cmd == 0x0c || cmd == 0x0d || cmd == 0x18 || cmd == 0x1f
                   || cmd == 0x20 || cmd == 0x23
                   || cmd == 0x80000018u || cmd == 0x8000001fu
                   || cmd == 0x80000023u) {
            if (cmdsz >= 24) {
                uint32_t no = fmt_mach_u32(h, cp + 8);
                if (no >= 24 && no < cmdsz && mf->ndylibs < 128) {
                    size_t nl = 0, maxl = cmdsz - no;
                    while (nl < maxl && cp[no + nl]) nl++;
                    if (nl) {
                        FmtMachDylib *dl = &mf->dylibs[mf->ndylibs++];
                        memset(dl, 0, sizeof *dl);
                        dl->name = cp + no;
                        dl->name_len = nl;
                        dl->cmd = cmd;
                        dl->timestamp = fmt_mach_u32(h, cp + 12);
                        dl->current_version = fmt_mach_u32(h, cp + 16);
                        dl->compat_version = fmt_mach_u32(h, cp + 20);
                        dl->is_id = cmd == 0x0d;
                    }
                }
            }
        }
        pos += cmdsz;
    }
    uint32_t ord = 1;
    for (size_t i = 0; i < mf->ndylibs; ++i) {
        if (mf->dylibs[i].is_id) mf->dylibs[i].ordinal = 0;
        else mf->dylibs[i].ordinal = ord++;
    }
    return 1;
}

static const FmtMachDylib *fmt_mach_dylib_for_ordinal(const FmtMach *mf,
                                                      int ordinal)
{
    if (ordinal <= 0) return NULL;
    for (size_t i = 0; i < mf->ndylibs; ++i)
        if (mf->dylibs[i].ordinal == (uint32_t)ordinal)
            return &mf->dylibs[i];
    return NULL;
}

static const FmtMachSec *fmt_mach_find_section(const FmtMach *mf,
                                               const char *name)
{
    for (size_t i = 0; i < mf->nsecs; ++i)
        if (strcmp(mf->secs[i].sect, name) == 0)
            return &mf->secs[i];
    return NULL;
}

typedef struct {
    const uint8_t *name;
    size_t name_len;
    const char *kind;
    int32_t ordinal;
    int type;
    int weak;
    int lazy;
    uint64_t address;
    int has_address;
    int64_t addend;
    const uint8_t *dylib;
    size_t dylib_len;
    int resolved;
} FmtMachImport;

typedef struct {
    FmtMachImport *items;
    size_t count, cap;
    uint64_t total;
    int truncated;
} FmtMachImports;

static void fmt_mach_imports_free(FmtMachImports *v)
{
    free(v->items);
    memset(v, 0, sizeof *v);
}

static void fmt_mach_import_push(FmtMachImports *v, const FmtMachImport *r)
{
    v->total++;
    if (v->count >= FMTQ_MAX_IMPORTS) {
        v->truncated = 1;
        return;
    }
    if (v->count == v->cap) {
        size_t nc = v->cap ? v->cap * 2 : 64;
        if (nc > FMTQ_MAX_IMPORTS) nc = FMTQ_MAX_IMPORTS;
        FmtMachImport *next = realloc(v->items, nc * sizeof *next);
        if (!next) {
            v->truncated = 1;
            return;
        }
        v->items = next;
        v->cap = nc;
    }
    v->items[v->count++] = *r;
}

static void fmt_mach_import_set_dylib(const FmtMach *mf, FmtMachImport *r)
{
    const uint8_t *dn = NULL;
    size_t dl = 0;
    const char *special = NULL;
    if (r->ordinal > 0) {
        const FmtMachDylib *d = fmt_mach_dylib_for_ordinal(mf, r->ordinal);
        if (d) {
            dn = d->name;
            dl = d->name_len;
        }
    } else if (r->ordinal == -1) {
        special = "main_executable";
    } else if (r->ordinal == -2) {
        special = "flat_lookup";
    } else if (r->ordinal == -3) {
        special = "weak_lookup";
    } else if (r->ordinal == 0) {
        special = "self";
    }
    if (dn) {
        r->dylib = dn;
        r->dylib_len = dl;
        r->resolved = 1;
    } else if (special) {
        r->dylib = (const uint8_t *)special;
        r->dylib_len = strlen(special);
        r->resolved = 1;
    }
}

static void fmt_mach_bind_collect(const FmtMach *mf, FmtMachImports *out,
                                  const uint8_t *stream, size_t size,
                                  int ptrsize, int is_lazy, const char *kind)
{
    size_t pos = 0;
    uint64_t ops = 0;
    int ordinal = 0, type = 0, flags = 0, segidx = -1;
    uint64_t segoff = 0;
    int64_t addend = 0;
    const uint8_t *sym = NULL;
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
            sym = stream + pos;
            symlen = z - pos;
            if (symlen > 512) symlen = 512;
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
        if (op == 0x90 || op == 0xa0 || op == 0xb0) {
            uint64_t skip = (uint64_t)ptrsize;
            if (op == 0xa0) {
                uint64_t v = 0;
                if (!macho_uleb(stream, size, &pos, &v)) break;
                skip += v;
            } else if (op == 0xb0) {
                skip += (uint64_t)imm * (uint64_t)ptrsize;
            }
            FmtMachImport r;
            memset(&r, 0, sizeof r);
            r.name = sym ? sym : (const uint8_t *)"";
            r.name_len = sym ? symlen : 0;
            r.kind = kind;
            r.ordinal = ordinal;
            r.type = type;
            r.weak = (flags & 1) != 0;
            r.lazy = is_lazy;
            r.addend = addend;
            if (segidx >= 0 && (size_t)segidx < mf->nsegs) {
                uint64_t va = mf->segs[segidx].vmaddr;
                if (va <= UINT64_MAX - segoff) {
                    r.address = va + segoff;
                    r.has_address = 1;
                }
            }
            fmt_mach_import_set_dylib(mf, &r);
            fmt_mach_import_push(out, &r);
            segoff += skip;
            continue;
        }
        if (op == 0xc0) {
            uint64_t count = 0, skip = 0;
            if (!macho_uleb(stream, size, &pos, &count)
                || !macho_uleb(stream, size, &pos, &skip))
                break;
            if (count > 4096) count = 4096;
            for (uint64_t i = 0; i < count; ++i) {
                FmtMachImport r;
                memset(&r, 0, sizeof r);
                r.name = sym ? sym : (const uint8_t *)"";
                r.name_len = sym ? symlen : 0;
                r.kind = kind;
                r.ordinal = ordinal;
                r.type = type;
                r.weak = (flags & 1) != 0;
                r.lazy = is_lazy;
                r.addend = addend;
                if (segidx >= 0 && (size_t)segidx < mf->nsegs) {
                    uint64_t va = mf->segs[segidx].vmaddr;
                    if (va <= UINT64_MAX - segoff) {
                        r.address = va + segoff;
                        r.has_address = 1;
                    }
                }
                fmt_mach_import_set_dylib(mf, &r);
                fmt_mach_import_push(out, &r);
                segoff += skip + (uint64_t)ptrsize;
            }
            continue;
        }
        break;
    }
}

static void fmt_mach_collect_imports(const FmtMach *mf, FmtMachImports *out)
{
    memset(out, 0, sizeof *out);
    int ptrsize = mf->h.is64 ? 8 : 4;
    if (mf->bind_size && mf->bind_off <= mf->len
        && mf->bind_size <= mf->len - mf->bind_off)
        fmt_mach_bind_collect(mf, out, mf->base + mf->bind_off,
                              (size_t)mf->bind_size, ptrsize, 0, "bind");
    if (mf->weak_size && mf->weak_off <= mf->len
        && mf->weak_size <= mf->len - mf->weak_off)
        fmt_mach_bind_collect(mf, out, mf->base + mf->weak_off,
                              (size_t)mf->weak_size, ptrsize, 0, "weak_bind");
    if (mf->lazy_size && mf->lazy_off <= mf->len
        && mf->lazy_size <= mf->len - mf->lazy_off)
        fmt_mach_bind_collect(mf, out, mf->base + mf->lazy_off,
                              (size_t)mf->lazy_size, ptrsize, 1, "lazy_bind");
    if (mf->chained_size >= 28 && mf->chained_off
        && mf->chained_off <= mf->len
        && mf->chained_size <= mf->len - mf->chained_off) {
        const uint8_t *d = mf->base + mf->chained_off;
        uint32_t imports_off = fmt_mach_u32(&mf->h, d + 8);
        uint32_t symbols_off = fmt_mach_u32(&mf->h, d + 12);
        uint32_t count = fmt_mach_u32(&mf->h, d + 16);
        uint32_t fmt = fmt_mach_u32(&mf->h, d + 20);
        uint32_t sfmt = fmt_mach_u32(&mf->h, d + 24);
        uint64_t row_sz = fmt == 1 ? 4 : fmt == 2 ? 8 : fmt == 3 ? 16 : 0;
        if (row_sz && sfmt == 0 && imports_off <= mf->chained_size
            && symbols_off <= mf->chained_size) {
            for (uint64_t i = 0; i < count && i < 4096; ++i) {
                uint64_t eoff = (uint64_t)imports_off + i * row_sz;
                if (eoff < imports_off || eoff + row_sz > mf->chained_size)
                    break;
                uint64_t raw = 0;
                uint32_t lib_ord = 0;
                int weak = 0;
                int64_t addend = 0;
                uint64_t name_off = 0;
                if (fmt == 1) {
                    raw = rex_rd32(d + eoff);
                    lib_ord = (uint32_t)(raw & 0xffu);
                    weak = (int)((raw >> 8) & 1u);
                    name_off = raw >> 9;
                } else if (fmt == 2) {
                    raw = rex_rd32(d + eoff);
                    lib_ord = (uint32_t)(raw & 0xffu);
                    weak = (int)((raw >> 8) & 1u);
                    name_off = raw >> 9;
                    addend = (int32_t)rex_rd32(d + eoff + 4);
                } else {
                    raw = rex_rd64(d + eoff);
                    lib_ord = (uint32_t)(raw & 0xffffu);
                    weak = (int)((raw >> 16) & 1u);
                    name_off = raw >> 32;
                    addend = (int64_t)rex_rd64(d + eoff + 8);
                }
                uint64_t noff = (uint64_t)symbols_off + name_off;
                if (noff >= mf->chained_size)
                    continue;
                const uint8_t *nm = d + noff;
                const uint8_t *z = memchr(nm, 0, (size_t)(mf->chained_size - noff));
                size_t nl = z ? (size_t)(z - nm) : (size_t)(mf->chained_size - noff);
                if (nl > 512) nl = 512;
                FmtMachImport r;
                memset(&r, 0, sizeof r);
                r.name = nm;
                r.name_len = nl;
                r.kind = "chained";
                r.ordinal = (int32_t)lib_ord;
                r.weak = weak;
                r.addend = addend;
                fmt_mach_import_set_dylib(mf, &r);
                fmt_mach_import_push(out, &r);
            }
        }
    }
    if (out->count == 0 && mf->have_symtab && mf->nsyms <= 2000000
        && mf->symoff <= mf->len && mf->stroff <= mf->len
        && mf->strsize <= mf->len - mf->stroff) {
        size_t esz = mf->h.is64 ? 16 : 12;
        if ((uint64_t)mf->nsyms * esz <= mf->len - mf->symoff) {
            const uint8_t *symtab = mf->base + mf->symoff;
            const uint8_t *strtab = mf->base + mf->stroff;
            for (uint64_t i = 0; i < mf->nsyms && i < 200000; ++i) {
                const uint8_t *np = symtab + i * esz;
                uint32_t strx = fmt_mach_u32(&mf->h, np);
                uint8_t ntype = np[4];
                uint16_t desc = mf->h.be ? fmt_rd16be(np + 6) : rex_rd16(np + 6);
                uint64_t val = mf->h.is64 ? fmt_mach_u64(&mf->h, np + 8)
                                          : fmt_mach_u32(&mf->h, np + 8);
                if ((ntype & 0x0e) != 0 || !(ntype & 0x01)) continue;
                if (strx >= mf->strsize) continue;
                const uint8_t *nm = strtab + strx;
                size_t maxl = (size_t)(mf->strsize - strx);
                size_t nl = 0;
                while (nl < maxl && nm[nl]) nl++;
                if (!nl) continue;
                FmtMachImport r;
                memset(&r, 0, sizeof r);
                r.name = nm;
                r.name_len = nl;
                r.kind = "symbol";
                uint32_t lo = (desc >> 8) & 0xffu;
                if (lo == 0xffu) r.ordinal = -1;
                else if (lo == 0xfeu) r.ordinal = -2;
                else if (lo == 0xfdu) r.ordinal = -3;
                else r.ordinal = (int32_t)lo;
                if (val) {
                    r.address = val;
                    r.has_address = 1;
                }
                fmt_mach_import_set_dylib(mf, &r);
                fmt_mach_import_push(out, &r);
            }
        }
    }
}

static int fmt_mach_has_debug_sections(const FmtMach *mf, int *count)
{
    int n = 0;
    for (size_t i = 0; i < mf->nsecs; ++i) {
        const FmtMachSec *s = &mf->secs[i];
        if (strcmp(s->seg, "__DWARF") == 0
            || strncmp(s->sect, "__debug", 7) == 0
            || strncmp(s->sect, "__zdebug", 8) == 0
            || strncmp(s->sect, ".debug", 6) == 0)
            n++;
    }
    if (count) *count = n;
    return n > 0;
}

static void fmt_mach_emit_build_obj(Buf *out, const FmtMach *mf, int *f)
{
    if (!mf->have_build && !mf->have_minver)
        return;
    uint32_t plat = mf->have_build ? mf->build_platform : mf->minver_platform;
    uint32_t minos = mf->have_build ? mf->build_minos : mf->minver_minos;
    uint32_t sdk = mf->have_build ? mf->build_sdk : mf->minver_sdk;
    char mv[32], sv[32];
    mach_fmt_version(minos, mv, sizeof mv);
    mach_fmt_version(sdk, sv, sizeof sv);
    buf_key(out, "build_version", f);
    buf_ch(out, '{');
    int bf = 1;
    buf_key(out, "platform", &bf);
    const char *pn = mach_platform_name(plat);
    buf_json_cstr(out, pn, strlen(pn));
    buf_dec_field(out, "platform_id", plat, &bf);
    buf_str_field(out, "min_os", (const uint8_t *)mv, strlen(mv), &bf);
    buf_str_field(out, "sdk", (const uint8_t *)sv, strlen(sv), &bf);
    if (mf->have_build)
        buf_dec_field(out, "tool_count", mf->build_ntools, &bf);
    buf_ch(out, '}');
}

static void fmt_mach_emit_source(Buf *out, const FmtMach *mf, int *f)
{
    if (!mf->have_source)
        return;
    char sv[64];
    mach_fmt_source_version(mf->source_version, sv, sizeof sv);
    buf_hex_field(out, "source_version", mf->source_version, f);
    buf_str_field(out, "source_version_string", (const uint8_t *)sv,
                  strlen(sv), f);
}

static void fmt_mach_emit_encryption(Buf *out, const FmtMach *mf, int *f)
{
    if (!mf->have_enc)
        return;
    buf_key(out, "encryption", f);
    buf_ch(out, '{');
    int ef = 1;
    buf_hex_field(out, "crypt_offset", mf->enc_off, &ef);
    buf_hex_field(out, "crypt_size", mf->enc_size, &ef);
    buf_dec_field(out, "crypt_id", mf->enc_id, &ef);
    buf_ch(out, '}');
}

static void fmt_mach_emit_codesig(Buf *out, const FmtMach *mf, int *f)
{
    buf_bool_field(out, "has_code_signature", mf->have_codesig, f);
    if (!mf->have_codesig)
        return;
    buf_hex_field(out, "code_signature_offset", mf->code_sig_off, f);
    buf_hex_field(out, "code_signature_file_offset",
                  mf->slice_offset + mf->code_sig_off, f);
    buf_dec_field(out, "code_signature_size", mf->code_sig_size, f);
}

static void fmt_mach_emit_dylibs_strings(Buf *out, const FmtMach *mf, int *f)
{
    buf_key(out, "dylibs", f);
    buf_ch(out, '[');
    for (size_t i = 0; i < mf->ndylibs; ++i) {
        if (i) buf_ch(out, ',');
        buf_json_str(out, mf->dylibs[i].name, mf->dylibs[i].name_len);
    }
    buf_ch(out, ']');
}

static void fmt_mach_emit_dylib_items(Buf *out, const FmtMach *mf, int *f,
                                      int imported_only)
{
    buf_key(out, "dylib_items", f);
    buf_ch(out, '[');
    int first = 1;
    for (size_t i = 0; i < mf->ndylibs; ++i) {
        const FmtMachDylib *d = &mf->dylibs[i];
        if (imported_only && d->is_id) continue;
        if (!first) buf_ch(out, ',');
        first = 0;
        char cur[32], comp[32];
        mach_fmt_version(d->current_version, cur, sizeof cur);
        mach_fmt_version(d->compat_version, comp, sizeof comp);
        buf_ch(out, '{');
        int xf = 1;
        buf_str_field(out, "name", d->name, d->name_len, &xf);
        buf_key(out, "command", &xf);
        const char *cn = fmt_mach_cmd_name(d->cmd);
        buf_json_cstr(out, cn, strlen(cn));
        buf_hex_field(out, "cmd", d->cmd, &xf);
        buf_dec_field(out, "ordinal", d->ordinal, &xf);
        buf_bool_field(out, "id", d->is_id, &xf);
        buf_hex_field(out, "timestamp", d->timestamp, &xf);
        buf_str_field(out, "current_version", (const uint8_t *)cur, strlen(cur), &xf);
        buf_str_field(out, "compatibility_version", (const uint8_t *)comp,
                      strlen(comp), &xf);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
}

static void fmt_mach_emit_import_row(Buf *out, const FmtMachImport *r, size_t idx,
                                     int *first)
{
    if (!*first) buf_ch(out, ',');
    *first = 0;
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "index", idx, &f);
    buf_dec_field(out, "symbol_index", idx, &f);
    buf_str_field(out, "name", r->name ? r->name : (const uint8_t *)"",
                  r->name_len, &f);
    buf_key(out, "kind", &f);
    buf_json_cstr(out, r->kind ? r->kind : "import", strlen(r->kind ? r->kind : "import"));
    buf_i64_field(out, "dylib_ordinal", r->ordinal, &f);
    if (r->dylib) {
        buf_str_field(out, "library", r->dylib, r->dylib_len, &f);
        buf_str_field(out, "dylib", r->dylib, r->dylib_len, &f);
    }
    buf_bool_field(out, "resolved", r->resolved, &f);
    if (!r->resolved) {
        buf_key(out, "reason", &f);
        buf_json_cstr(out, "unresolved_dylib", strlen("unresolved_dylib"));
    }
    if (r->has_address) {
        buf_hex_field(out, "address", r->address, &f);
        buf_hex_field(out, "slot", r->address, &f);
        buf_hex_field(out, "slot_address", r->address, &f);
        buf_hex_field(out, "import_slot", r->address, &f);
    }
    if (r->weak) buf_bool_field(out, "weak_import", 1, &f);
    if (r->lazy) buf_bool_field(out, "lazy", 1, &f);
    if (r->addend) buf_i64_field(out, "addend", r->addend, &f);
    buf_key(out, "resolved_type", &f);
    buf_json_cstr(out, "import", strlen("import"));
    buf_ch(out, '}');
}

static int emit_fmt_macho_summary(Buf *out, const uint8_t *path, size_t path_len)
{
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    FmtMach mf;
    if (!fmt_mach_parse(map, sz, &mf)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    FmtMachImports imps;
    fmt_mach_collect_imports(&mf, &imps);
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "format", &f);
    if (mf.fat) buf_json_cstr(out, "Mach-O Fat", 10);
    else buf_json_cstr(out, "Mach-O", 6);
    buf_key(out, "arch", &f);
    const char *an = macho_cpu_name(mf.h.cputype);
    buf_json_cstr(out, an, strlen(an));
    buf_hex_field(out, "cputype", mf.h.cputype, &f);
    buf_hex_field(out, "cpusubtype", mf.h.cpusubtype, &f);
    buf_key(out, "filetype", &f);
    const char *ftn = macho_filetype_name(mf.h.filetype);
    buf_json_cstr(out, ftn, strlen(ftn));
    buf_hex_field(out, "filetype_id", mf.h.filetype, &f);
    buf_hex_field(out, "file_size", sz, &f);
    buf_bool_field(out, "fat", mf.fat, &f);
    if (mf.fat) {
        buf_hex_field(out, "slice_offset", mf.slice_offset, &f);
        buf_hex_field(out, "slice_size", mf.slice_size, &f);
        buf_key(out, "slices", &f);
        buf_ch(out, '[');
        for (uint32_t i = 0; i < mf.fat_count; ++i) {
            if (i) buf_ch(out, ',');
            buf_ch(out, '{');
            int sf = 1;
            buf_dec_field(out, "index", i, &sf);
            buf_key(out, "cpu", &sf);
            const char *cn = macho_cpu_name(mf.fat_slices[i].cpu);
            buf_json_cstr(out, cn, strlen(cn));
            buf_hex_field(out, "cputype", mf.fat_slices[i].cpu, &sf);
            buf_hex_field(out, "cpusubtype", mf.fat_slices[i].cpusubtype, &sf);
            buf_hex_field(out, "offset", mf.fat_slices[i].offset, &sf);
            buf_hex_field(out, "size", mf.fat_slices[i].size, &sf);
            buf_ch(out, '}');
        }
        buf_ch(out, ']');
    }
    uint64_t entry = 0;
    int have_entry = mf.have_main;
    if (mf.have_main && mf.have_text && mf.text_vm <= UINT64_MAX - mf.entryoff) {
        entry = mf.text_vm + mf.entryoff;
    }
    buf_bool_field(out, "has_main", have_entry, &f);
    if (have_entry) {
        buf_hex_field(out, "entry_file_offset", mf.entryoff, &f);
        buf_hex_field(out, "entry", entry, &f);
        buf_hex_field(out, "entry_va", entry, &f);
    }
    buf_bool_field(out, "pie", (mf.h.flags & 0x200000u) != 0, &f);
    buf_bool_field(out, "nx_stack", (mf.h.flags & 0x20000u) == 0, &f);
    buf_bool_field(out, "allow_stack_execution", (mf.h.flags & 0x20000u) != 0, &f);
    buf_bool_field(out, "no_heap_execution", (mf.h.flags & 0x1000000u) != 0, &f);
    buf_bool_field(out, "two_level", (mf.h.flags & 0x80u) != 0, &f);
    buf_bool_field(out, "setuid_safe", (mf.h.flags & 0x80000u) != 0, &f);
    buf_hex_field(out, "flags", mf.h.flags, &f);
    buf_dec_field(out, "segment_count", mf.nsegs, &f);
    buf_dec_field(out, "section_count", mf.nsecs, &f);
    buf_dec_field(out, "dylib_count", mf.ndylibs, &f);
    buf_dec_field(out, "import_count", imps.total, &f);
    buf_bool_field(out, "imports_truncated", imps.truncated, &f);
    if (mf.have_uuid)
        buf_str_field(out, "uuid", (const uint8_t *)mf.uuid, strlen(mf.uuid), &f);
    fmt_mach_emit_dylibs_strings(out, &mf, &f);
    fmt_mach_emit_dylib_items(out, &mf, &f, 0);
    if (mf.dylinker)
        buf_str_field(out, "dylinker", mf.dylinker, mf.dylinker_len, &f);
    if (mf.rpath)
        buf_str_field(out, "rpath", mf.rpath, mf.rpath_len, &f);
    fmt_mach_emit_codesig(out, &mf, &f);
    fmt_mach_emit_encryption(out, &mf, &f);
    fmt_mach_emit_build_obj(out, &mf, &f);
    fmt_mach_emit_source(out, &mf, &f);
    uint64_t export_off = mf.trie_off ? mf.trie_off : mf.export_off;
    uint64_t export_size = mf.trie_off ? mf.trie_size : mf.export_size;
    mach_emit_exports(out, mf.base, mf.len, export_off, export_size, 64,
                      mf.text_vm, mf.have_text, &f);
    /* Segments compact list. */
    buf_key(out, "segments", &f);
    buf_ch(out, '[');
    for (size_t i = 0; i < mf.nsegs; ++i) {
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int sf = 1;
        buf_str_field(out, "name", (const uint8_t *)mf.segs[i].name,
                      strlen(mf.segs[i].name), &sf);
        buf_hex_field(out, "vmaddr", mf.segs[i].vmaddr, &sf);
        buf_hex_field(out, "vmsize", mf.segs[i].vmsize, &sf);
        buf_hex_field(out, "fileoff", mf.segs[i].fileoff, &sf);
        buf_hex_field(out, "filesize", mf.segs[i].filesize, &sf);
        buf_dec_field(out, "nsects", mf.segs[i].nsects, &sf);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_key(out, "provenance", &f);
    buf_json_cstr(out, "macho_load_commands", strlen("macho_load_commands"));
    buf_key(out, "confidence", &f);
    buf_json_cstr(out, "high", strlen("high"));
    buf_ch(out, '}');
    fmt_mach_imports_free(&imps);
    fmt_close_map(map, sz);
    return AN_OK;
}

static int emit_fmt_macho_segments(Buf *out, const uint8_t *path, size_t path_len)
{
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    FmtMach mf;
    if (!fmt_mach_parse(map, sz, &mf)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, mf.fat ? "Mach-O Fat" : "Mach-O", mf.fat ? 10 : 6);
    buf_bool_field(out, "valid", 1, &f);
    buf_key(out, "items", &f);
    buf_ch(out, '[');
    for (size_t i = 0; i < mf.nsegs; ++i) {
        const FmtMachSeg *sg = &mf.segs[i];
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int sf = 1;
        buf_dec_field(out, "index", i, &sf);
        buf_str_field(out, "name", (const uint8_t *)sg->name,
                      strlen(sg->name), &sf);
        buf_hex_field(out, "vmaddr", sg->vmaddr, &sf);
        buf_hex_field(out, "vmsize", sg->vmsize, &sf);
        buf_hex_field(out, "fileoff", sg->fileoff, &sf);
        buf_hex_field(out, "filesize", sg->filesize, &sf);
        buf_dec_field(out, "initprot", sg->initprot, &sf);
        buf_dec_field(out, "maxprot", sg->maxprot, &sf);
        buf_dec_field(out, "nsects", sg->nsects, &sf);
        buf_hex_field(out, "flags", sg->flags, &sf);
        buf_bool_field(out, "read", (sg->initprot & 1) != 0, &sf);
        buf_bool_field(out, "write", (sg->initprot & 2) != 0, &sf);
        buf_bool_field(out, "exec", (sg->initprot & 4) != 0, &sf);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_key(out, "section_items", &f);
    buf_ch(out, '[');
    for (size_t i = 0; i < mf.nsecs; ++i) {
        const FmtMachSec *sec = &mf.secs[i];
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int xf = 1;
        buf_dec_field(out, "index", i, &xf);
        buf_str_field(out, "name", (const uint8_t *)sec->sect,
                      strlen(sec->sect), &xf);
        buf_str_field(out, "segment", (const uint8_t *)sec->seg,
                      strlen(sec->seg), &xf);
        buf_hex_field(out, "addr", sec->addr, &xf);
        buf_hex_field(out, "size", sec->size, &xf);
        buf_hex_field(out, "offset", sec->offset, &xf);
        buf_hex_field(out, "flags", sec->flags, &xf);
        buf_hex_field(out, "align", sec->align, &xf);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_ch(out, '}');
    fmt_close_map(map, sz);
    return AN_OK;
}

static int emit_fmt_macho_relocs(Buf *out, const uint8_t *path, size_t path_len,
                                 uint64_t cursor, uint64_t limit)
{
    if (limit == 0) limit = 256;
    if (limit > AN_MAX_PAGE) limit = AN_MAX_PAGE;
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    FmtMach mf;
    if (!fmt_mach_parse(map, sz, &mf)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    uint64_t total = mf.extrel_count + mf.locrel_count;
    if (total > FMTQ_MAX_RELOCS) total = FMTQ_MAX_RELOCS;
    if (cursor > total) {
        fmt_close_map(map, sz);
        return AN_ERR_CURSOR;
    }
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, mf.fat ? "Mach-O Fat" : "Mach-O", mf.fat ? 10 : 6);
    buf_key(out, "items", &f);
    buf_ch(out, '[');
    uint64_t global = 0, emitted = 0, next = 0;
    int has_next = 0, trunc = 0, first = 1;
    for (int table = 0; table < 2 && !has_next; ++table) {
        uint64_t roff = table == 0 ? mf.extrel_off : mf.locrel_off;
        uint64_t rcount = table == 0 ? mf.extrel_count : mf.locrel_count;
        for (uint64_t i = 0; i < rcount; ++i, ++global) {
            if (global >= FMTQ_MAX_RELOCS) { trunc = 1; break; }
            if (roff > mf.len || i > (mf.len - roff) / 8
                || roff + i * 8 + 8 > mf.len) {
                trunc = 1;
                break;
            }
            if (global < cursor)
                continue;
            if (emitted >= limit) {
                has_next = 1;
                next = global;
                break;
            }
            const uint8_t *rp = mf.base + roff + i * 8;
            uint32_t w0 = fmt_mach_u32(&mf.h, rp);
            uint32_t w1 = fmt_mach_u32(&mf.h, rp + 4);
            int scattered = (w0 & 0x80000000u) != 0;
            if (!first) buf_ch(out, ',');
            first = 0;
            buf_ch(out, '{');
            int xf = 1;
            buf_dec_field(out, "index", global, &xf);
            buf_key(out, "table", &xf);
            buf_json_cstr(out, table == 0 ? "external" : "local", table == 0 ? 8 : 5);
            if (scattered) {
                buf_bool_field(out, "scattered", 1, &xf);
                buf_hex_field(out, "raw0", w0, &xf);
                buf_hex_field(out, "raw1", w1, &xf);
                buf_hex_field(out, "offset", w0 & 0xffffffu, &xf);
                buf_dec_field(out, "type", (w0 >> 24) & 0x0fu, &xf);
                buf_key(out, "type_name", &xf);
                const char *tn = mach_reloc_type_name(mf.h.cputype, (w0 >> 24) & 0x0fu);
                buf_json_cstr(out, tn, strlen(tn));
            } else {
                int32_t addr = (int32_t)w0;
                uint32_t symnum = w1 & 0x00ffffffu;
                uint32_t pcrel = (w1 >> 24) & 1u;
                uint32_t length = (w1 >> 25) & 3u;
                uint32_t ext = (w1 >> 27) & 1u;
                uint32_t rtype = (w1 >> 28) & 0x0fu;
                buf_hex_field(out, "offset", (uint32_t)addr, &xf);
                buf_i64_field(out, "address", addr, &xf);
                buf_hex_field(out, "symbolnum", symnum, &xf);
                buf_bool_field(out, "pcrel", (int)pcrel, &xf);
                buf_dec_field(out, "length", length, &xf);
                buf_bool_field(out, "extern", (int)ext, &xf);
                buf_dec_field(out, "type", rtype, &xf);
                buf_key(out, "type_name", &xf);
                const char *tn = mach_reloc_type_name(mf.h.cputype, rtype);
                buf_json_cstr(out, tn, strlen(tn));
                if (ext && symnum < mf.nsyms) {
                    size_t nl = 0;
                    const uint8_t *nm = mach_sym_name_at(mf.base, mf.len, 0,
                                                         mf.len, &mf.h, symnum,
                                                         mf.symoff, mf.nsyms,
                                                         mf.stroff, mf.strsize, &nl);
                    if (nm && nl)
                        buf_str_field(out, "symbol", nm, nl, &xf);
                }
            }
            buf_ch(out, '}');
            emitted++;
        }
    }
    buf_ch(out, ']');
    buf_dec_field(out, "count", total, &f);
    buf_bool_field(out, "truncated", trunc, &f);
    buf_key(out, "stop_reason", &f);
    buf_json_cstr(out, has_next ? "page_limit" : "end", has_next ? 10 : 3);
    if (has_next) {
        buf_key(out, "next_cursor", &f);
        buf_hex_str(out, next);
    }
    buf_ch(out, '}');
    fmt_close_map(map, sz);
    return AN_OK;
}

static int emit_fmt_macho_dynamic(Buf *out, const uint8_t *path, size_t path_len)
{
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    FmtMach mf;
    if (!fmt_mach_parse(map, sz, &mf)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    FmtMachImports imps;
    fmt_mach_collect_imports(&mf, &imps);
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, mf.fat ? "Mach-O Fat" : "Mach-O", mf.fat ? 10 : 6);
    buf_bool_field(out, "present", 1, &f);
    buf_key(out, "load_commands", &f);
    buf_ch(out, '[');
    for (size_t i = 0; i < mf.ncmds; ++i) {
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int cf = 1;
        buf_dec_field(out, "index", i, &cf);
        buf_hex_field(out, "cmd", mf.cmds[i].cmd, &cf);
        buf_key(out, "name", &cf);
        const char *cn = fmt_mach_cmd_name(mf.cmds[i].cmd);
        buf_json_cstr(out, cn, strlen(cn));
        buf_hex_field(out, "size", mf.cmds[i].size, &cf);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    fmt_mach_emit_dylibs_strings(out, &mf, &f);
    fmt_mach_emit_dylib_items(out, &mf, &f, 0);
    if (mf.dylinker)
        buf_str_field(out, "dylinker", mf.dylinker, mf.dylinker_len, &f);
    if (mf.rpath)
        buf_str_field(out, "rpath", mf.rpath, mf.rpath_len, &f);
    buf_dec_field(out, "imports_total", imps.total, &f);
    buf_bool_field(out, "imports_truncated", imps.truncated || imps.count > 512, &f);
    buf_key(out, "import_items", &f);
    buf_ch(out, '[');
    int ifirst = 1;
    size_t icount = imps.count < 512 ? imps.count : 512;
    for (size_t i = 0; i < icount; ++i)
        fmt_mach_emit_import_row(out, &imps.items[i], i, &ifirst);
    buf_ch(out, ']');
    uint64_t export_off = mf.trie_off ? mf.trie_off : mf.export_off;
    uint64_t export_size = mf.trie_off ? mf.trie_size : mf.export_size;
    mach_emit_exports(out, mf.base, mf.len, export_off, export_size, 512,
                      mf.text_vm, mf.have_text, &f);
    fmt_mach_emit_codesig(out, &mf, &f);
    fmt_mach_emit_encryption(out, &mf, &f);
    buf_key(out, "provenance", &f);
    buf_json_cstr(out, "macho_load_commands", strlen("macho_load_commands"));
    buf_ch(out, '}');
    fmt_mach_imports_free(&imps);
    fmt_close_map(map, sz);
    return AN_OK;
}

static int emit_fmt_macho_notes(Buf *out, const uint8_t *path, size_t path_len)
{
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    FmtMach mf;
    if (!fmt_mach_parse(map, sz, &mf)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, mf.fat ? "Mach-O Fat" : "Mach-O", mf.fat ? 10 : 6);
    buf_key(out, "notes", &f);
    buf_ch(out, '[');
    uint64_t count = 0;
    int nf = 1;
    if (mf.have_uuid) {
        if (!nf) buf_ch(out, ','); nf = 0; count++;
        buf_ch(out, '{');
        int ef = 1;
        buf_key(out, "kind", &ef);
        buf_json_cstr(out, "uuid", strlen("uuid"));
        buf_str_field(out, "uuid", (const uint8_t *)mf.uuid, strlen(mf.uuid), &ef);
        buf_ch(out, '}');
    }
    if (mf.have_build || mf.have_minver) {
        if (!nf) buf_ch(out, ','); nf = 0; count++;
        uint32_t plat = mf.have_build ? mf.build_platform : mf.minver_platform;
        uint32_t minos = mf.have_build ? mf.build_minos : mf.minver_minos;
        uint32_t sdk = mf.have_build ? mf.build_sdk : mf.minver_sdk;
        char mv[32], sv[32];
        mach_fmt_version(minos, mv, sizeof mv);
        mach_fmt_version(sdk, sv, sizeof sv);
        buf_ch(out, '{');
        int ef = 1;
        buf_key(out, "kind", &ef);
        buf_json_cstr(out, "build_version", strlen("build_version"));
        buf_key(out, "platform", &ef);
        const char *pn = mach_platform_name(plat);
        buf_json_cstr(out, pn, strlen(pn));
        buf_str_field(out, "min_os", (const uint8_t *)mv, strlen(mv), &ef);
        buf_str_field(out, "sdk", (const uint8_t *)sv, strlen(sv), &ef);
        buf_ch(out, '}');
    }
    if (mf.have_source) {
        if (!nf) buf_ch(out, ','); nf = 0; count++;
        char sv[64];
        mach_fmt_source_version(mf.source_version, sv, sizeof sv);
        buf_ch(out, '{');
        int ef = 1;
        buf_key(out, "kind", &ef);
        buf_json_cstr(out, "source_version", strlen("source_version"));
        buf_hex_field(out, "value", mf.source_version, &ef);
        buf_str_field(out, "version", (const uint8_t *)sv, strlen(sv), &ef);
        buf_ch(out, '}');
    }
    if (mf.have_codesig) {
        if (!nf) buf_ch(out, ','); nf = 0; count++;
        buf_ch(out, '{');
        int ef = 1;
        buf_key(out, "kind", &ef);
        buf_json_cstr(out, "code_signature", strlen("code_signature"));
        buf_hex_field(out, "offset", mf.code_sig_off, &ef);
        buf_dec_field(out, "size", mf.code_sig_size, &ef);
        buf_ch(out, '}');
    }
    if (mf.have_enc) {
        if (!nf) buf_ch(out, ','); nf = 0; count++;
        buf_ch(out, '{');
        int ef = 1;
        buf_key(out, "kind", &ef);
        buf_json_cstr(out, "encryption", strlen("encryption"));
        buf_hex_field(out, "crypt_offset", mf.enc_off, &ef);
        buf_hex_field(out, "crypt_size", mf.enc_size, &ef);
        buf_dec_field(out, "crypt_id", mf.enc_id, &ef);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_dec_field(out, "count", count, &f);
    if (mf.have_uuid)
        buf_str_field(out, "uuid", (const uint8_t *)mf.uuid, strlen(mf.uuid), &f);
    fmt_mach_emit_build_obj(out, &mf, &f);
    fmt_mach_emit_source(out, &mf, &f);
    fmt_mach_emit_codesig(out, &mf, &f);
    fmt_mach_emit_encryption(out, &mf, &f);
    buf_key(out, "provenance", &f);
    buf_json_cstr(out, "macho_load_commands", strlen("macho_load_commands"));
    buf_ch(out, '}');
    fmt_close_map(map, sz);
    return AN_OK;
}

static int emit_fmt_macho_line(Buf *out, const uint8_t *path, size_t path_len,
                               uint64_t va)
{
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    FmtMach mf;
    if (!fmt_mach_parse(map, sz, &mf)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    int dbg_secs = 0;
    fmt_mach_has_debug_sections(&mf, &dbg_secs);
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, mf.fat ? "Mach-O Fat" : "Mach-O", mf.fat ? 10 : 6);
    buf_hex_field(out, "va", va, &f);
    buf_bool_field(out, "available", 0, &f);
    buf_bool_field(out, "found", 0, &f);
    if (mf.have_uuid) {
        buf_str_field(out, "uuid", (const uint8_t *)mf.uuid, strlen(mf.uuid), &f);
        buf_str_field(out, "dsym_uuid", (const uint8_t *)mf.uuid,
                      strlen(mf.uuid), &f);
    }
    fmt_mach_emit_build_obj(out, &mf, &f);
    fmt_mach_emit_source(out, &mf, &f);
    buf_bool_field(out, "debug_sections_present", dbg_secs > 0, &f);
    buf_dec_field(out, "debug_section_count", dbg_secs, &f);
    buf_key(out, "reason", &f);
    if (dbg_secs > 0)
        buf_json_cstr(out, "macho_dwarf_line_not_parsed", strlen("macho_dwarf_line_not_parsed"));
    else
        buf_json_cstr(out, "no_debug_line", strlen("no_debug_line"));
    buf_ch(out, '}');
    fmt_close_map(map, sz);
    return AN_OK;
}

static int emit_fmt_macho_inline(Buf *out, const uint8_t *path, size_t path_len,
                                 uint64_t va)
{
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    FmtMach mf;
    if (!fmt_mach_parse(map, sz, &mf)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    int dbg_secs = 0;
    fmt_mach_has_debug_sections(&mf, &dbg_secs);
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, mf.fat ? "Mach-O Fat" : "Mach-O", mf.fat ? 10 : 6);
    buf_hex_field(out, "va", va, &f);
    buf_bool_field(out, "available", 0, &f);
    buf_bool_field(out, "found", 0, &f);
    buf_key(out, "items", &f);
    buf_lit(out, "[]");
    buf_key(out, "frames", &f);
    buf_lit(out, "[]");
    buf_key(out, "reason", &f);
    if (dbg_secs > 0)
        buf_json_cstr(out, "macho_dwarf_inline_not_parsed", strlen("macho_dwarf_inline_not_parsed"));
    else
        buf_json_cstr(out, "no_dwarf_inline", strlen("no_dwarf_inline"));
    buf_ch(out, '}');
    fmt_close_map(map, sz);
    return AN_OK;
}

static int emit_fmt_macho_debuginfo(Buf *out, const uint8_t *path, size_t path_len)
{
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    FmtMach mf;
    if (!fmt_mach_parse(map, sz, &mf)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    int dbg_secs = 0;
    fmt_mach_has_debug_sections(&mf, &dbg_secs);
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, mf.fat ? "Mach-O Fat" : "Mach-O", mf.fat ? 10 : 6);
    buf_bool_field(out, "build_id_present", mf.have_uuid, &f);
    if (mf.have_uuid)
        buf_str_field(out, "build_id", (const uint8_t *)mf.uuid,
                      strlen(mf.uuid), &f);
    buf_bool_field(out, "has_debuglink", 0, &f);
    buf_bool_field(out, "has_debugaltlink", 0, &f);
    buf_bool_field(out, "opt_in", getenv("REX_DEBUGINFOD") != NULL
                   || getenv("REX_DEBUGINFOD_DIR") != NULL, &f);
    buf_bool_field(out, "debug_valid", dbg_secs > 0, &f);
    buf_bool_field(out, "alt_valid", 0, &f);
    buf_bool_field(out, "dwo_valid", 0, &f);
    buf_bool_field(out, "available", dbg_secs > 0, &f);
    buf_bool_field(out, "debug_sections_present", dbg_secs > 0, &f);
    buf_dec_field(out, "debug_section_count", dbg_secs, &f);
    if (mf.have_uuid) {
        buf_str_field(out, "uuid", (const uint8_t *)mf.uuid, strlen(mf.uuid), &f);
        buf_str_field(out, "dsym_uuid", (const uint8_t *)mf.uuid,
                      strlen(mf.uuid), &f);
    }
    buf_key(out, "source", &f);
    buf_json_cstr(out, "macho_load_commands", strlen("macho_load_commands"));
    fmt_mach_emit_build_obj(out, &mf, &f);
    fmt_mach_emit_source(out, &mf, &f);
    fmt_mach_emit_codesig(out, &mf, &f);
    if (!dbg_secs) {
        buf_key(out, "reason", &f);
        buf_json_cstr(out, "no_debug_sections", strlen("no_debug_sections"));
    } else {
        buf_key(out, "reason", &f);
        buf_json_cstr(out, "macho_dwarf_not_parsed", strlen("macho_dwarf_not_parsed"));
    }
    buf_ch(out, '}');
    fmt_close_map(map, sz);
    return AN_OK;
}

static int emit_fmt_macho_resolve(Buf *out, const uint8_t *path, size_t path_len,
                                  uint64_t cursor, uint64_t limit,
                                  const uint8_t *filter, size_t filter_len)
{
    if (limit == 0 || limit > 256) limit = 64;
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    FmtMach mf;
    if (!fmt_mach_parse(map, sz, &mf)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    FmtMachImports imps;
    fmt_mach_collect_imports(&mf, &imps);
    if (cursor > imps.count) {
        fmt_mach_imports_free(&imps);
        fmt_close_map(map, sz);
        return AN_ERR_CURSOR;
    }
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, mf.fat ? "Mach-O Fat" : "Mach-O", mf.fat ? 10 : 6);
    buf_key(out, "items", &f);
    buf_ch(out, '[');
    uint64_t emitted = 0, next = 0;
    int has_next = 0, first = 1;
    for (uint64_t i = cursor; i < imps.count; ++i) {
        const FmtMachImport *r = &imps.items[i];
        if (filter_len) {
            if (!r->name || r->name_len < filter_len) continue;
            if (!memmem(r->name, r->name_len, filter, filter_len)) continue;
        }
        if (emitted >= limit) { has_next = 1; next = i; break; }
        fmt_mach_emit_import_row(out, r, i, &first);
        emitted++;
    }
    buf_ch(out, ']');
    buf_key(out, "stop_reason", &f);
    buf_json_cstr(out, has_next ? "page_limit" : "end", has_next ? 10 : 3);
    if (has_next) {
        buf_key(out, "next_cursor", &f);
        buf_hex_str(out, next);
    }
    buf_bool_field(out, "truncated", imps.truncated, &f);
    buf_ch(out, '}');
    fmt_mach_imports_free(&imps);
    fmt_close_map(map, sz);
    return AN_OK;
}

static int emit_fmt_macho_deps(Buf *out, const uint8_t *path, size_t path_len,
                               uint64_t limit)
{
    if (limit == 0 || limit > 256) limit = 64;
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    FmtMach mf;
    if (!fmt_mach_parse(map, sz, &mf)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, mf.fat ? "Mach-O Fat" : "Mach-O", mf.fat ? 10 : 6);
    buf_key(out, "items", &f);
    buf_ch(out, '[');
    uint64_t rows = 0;
    int first = 1, truncated = 0;
    for (size_t i = 0; i < mf.ndylibs; ++i) {
        const FmtMachDylib *d = &mf.dylibs[i];
        if (d->is_id) continue;
        if (rows >= limit) { truncated = 1; break; }
        if (!first) buf_ch(out, ',');
        first = 0;
        rows++;
        char cur[32], comp[32];
        mach_fmt_version(d->current_version, cur, sizeof cur);
        mach_fmt_version(d->compat_version, comp, sizeof comp);
        buf_ch(out, '{');
        int xf = 1;
        buf_str_field(out, "name", d->name, d->name_len, &xf);
        buf_str_field(out, "path", d->name, d->name_len, &xf);
        buf_key(out, "kind", &xf);
        const char *cn = fmt_mach_cmd_name(d->cmd);
        buf_json_cstr(out, cn, strlen(cn));
        buf_hex_field(out, "cmd", d->cmd, &xf);
        buf_dec_field(out, "ordinal", d->ordinal, &xf);
        buf_hex_field(out, "timestamp", d->timestamp, &xf);
        buf_str_field(out, "current_version", (const uint8_t *)cur,
                      strlen(cur), &xf);
        buf_str_field(out, "compatibility_version", (const uint8_t *)comp,
                      strlen(comp), &xf);
        buf_bool_field(out, "found", 0, &xf);
        buf_bool_field(out, "valid", 1, &xf);
        buf_key(out, "requested_by", &xf);
        buf_json_cstr(out, "main", strlen("main"));
        buf_dec_field(out, "depth", 0, &xf);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_dec_field(out, "count", rows, &f);
    buf_bool_field(out, "truncated", truncated, &f);
    buf_ch(out, '}');
    fmt_close_map(map, sz);
    return AN_OK;
}

typedef struct {
    uint64_t addr;
    uint16_t source;
    int has_name;
    char name[96];
    size_t name_len;
} FmtMachFunc;

static int fmt_mach_func_cmp(const void *a, const void *b)
{
    const FmtMachFunc *x = a, *y = b;
    if (x->addr < y->addr) return -1;
    if (x->addr > y->addr) return 1;
    return 0;
}

static void fmt_mach_func_add(FmtMachFunc **arr, size_t *n, size_t *cap,
                              uint64_t addr, uint16_t source,
                              const uint8_t *name, size_t nl)
{
    if (!addr || *n >= 16384) return;
    for (size_t i = 0; i < *n; ++i) {
        if ((*arr)[i].addr == addr) {
            (*arr)[i].source |= source;
            if (name && nl && !(*arr)[i].has_name) {
                size_t c = nl < sizeof (*arr)[i].name - 1 ? nl : sizeof (*arr)[i].name - 1;
                memcpy((*arr)[i].name, name, c);
                (*arr)[i].name[c] = 0;
                (*arr)[i].name_len = c;
                (*arr)[i].has_name = 1;
            }
            return;
        }
    }
    if (*n == *cap) {
        size_t nc = *cap ? *cap * 2 : 64;
        if (nc > 16384) nc = 16384;
        FmtMachFunc *next = realloc(*arr, nc * sizeof *next);
        if (!next) return;
        *arr = next;
        *cap = nc;
    }
    FmtMachFunc *f = &(*arr)[(*n)++];
    memset(f, 0, sizeof *f);
    f->addr = addr;
    f->source = source;
    if (name && nl) {
        size_t c = nl < sizeof f->name - 1 ? nl : sizeof f->name - 1;
        memcpy(f->name, name, c);
        f->name[c] = 0;
        f->name_len = c;
        f->has_name = 1;
    }
}

static int emit_fmt_macho_funcs(Buf *out, const uint8_t *path, size_t path_len,
                                uint64_t cursor, uint64_t limit,
                                const uint8_t *name, size_t name_len)
{
    if (limit == 0) limit = 64;
    if (limit > AN_MAX_PAGE) limit = AN_MAX_PAGE;
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    FmtMach mf;
    if (!fmt_mach_parse(map, sz, &mf)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    FmtMachFunc *arr = NULL;
    size_t n = 0, cap = 0;
    if (mf.have_symtab && mf.nsyms <= 2000000 && mf.symoff <= mf.len
        && mf.stroff <= mf.len && mf.strsize <= mf.len - mf.stroff) {
        size_t esz = mf.h.is64 ? 16 : 12;
        if ((uint64_t)mf.nsyms * esz <= mf.len - mf.symoff) {
            const uint8_t *symtab = mf.base + mf.symoff;
            const uint8_t *strtab = mf.base + mf.stroff;
            for (uint64_t i = 0; i < mf.nsyms && i < 200000; ++i) {
                const uint8_t *np = symtab + i * esz;
                uint32_t strx = fmt_mach_u32(&mf.h, np);
                uint8_t ntype = np[4], sect = np[5];
                uint64_t val = mf.h.is64 ? fmt_mach_u64(&mf.h, np + 8)
                                         : fmt_mach_u32(&mf.h, np + 8);
                uint8_t type = ntype & 0x0e;
                if (type != 0x0e && type != 0x0c && type != 0x02) continue;
                if (sect == 0 || sect > mf.nsecs) continue;
                const FmtMachSec *ms = &mf.secs[sect - 1];
                int code = (ms->flags & 0x80000400u) != 0 || (ms->flags & 0xffu) == 8;
                if (!code) continue;
                if (val < ms->addr || val >= ms->addr + ms->size) continue;
                if (strx >= mf.strsize) continue;
                const uint8_t *nm = strtab + strx;
                size_t maxl = (size_t)(mf.strsize - strx);
                size_t nl = 0;
                while (nl < maxl && nm[nl]) nl++;
                if (!nl) continue;
                const uint8_t *dn = nm;
                if (nl > 1 && dn[0] == '_') { dn++; nl--; }
                fmt_mach_func_add(&arr, &n, &cap, val, FUNC_SRC_SYMBOL, dn, nl);
            }
        }
    }
    if (mf.have_text && mf.fnstarts_off && mf.fnstarts_size
        && mf.fnstarts_off <= mf.len && mf.fnstarts_size <= mf.len - mf.fnstarts_off
        && mf.fnstarts_size <= (8u << 20)) {
        const uint8_t *fp = mf.base + mf.fnstarts_off;
        size_t fsz = (size_t)mf.fnstarts_size, pos = 0;
        uint64_t cur = mf.text_vm;
        while (pos < fsz && n < 16384) {
            uint64_t delta = 0;
            if (!macho_uleb(fp, fsz, &pos, &delta) || delta == 0) break;
            if (cur > UINT64_MAX - delta) break;
            cur += delta;
            fmt_mach_func_add(&arr, &n, &cap, cur, FUNC_SRC_FUNCSTARTS, NULL, 0);
        }
    }
    if (mf.have_main && mf.have_text && mf.text_vm <= UINT64_MAX - mf.entryoff)
        fmt_mach_func_add(&arr, &n, &cap, mf.text_vm + mf.entryoff,
                          FUNC_SRC_ENTRY, NULL, 0);
    if (n > 1) qsort(arr, n, sizeof *arr, fmt_mach_func_cmp);
    for (size_t i = 0; i < n; ++i) {
        if (!arr[i].has_name) {
            int m = snprintf(arr[i].name, sizeof arr[i].name, "sub_%llx",
                             (unsigned long long)arr[i].addr);
            arr[i].name_len = m > 0 ? (size_t)m : 0;
        }
    }
    size_t start = 0;
    while (start < n && arr[start].addr < cursor) start++;
    buf_lit(out, "{\"schema_version\":1,\"items\":[");
    uint64_t rows = 0;
    size_t i = start;
    while (i < n) {
        const FmtMachFunc *f = &arr[i];
        if (name_len > 0 && !(f->name_len == name_len
                              && memcmp(f->name, name, name_len) == 0)) {
            i++;
            continue;
        }
        if (rows == limit) break;
        if (rows) buf_ch(out, ',');
        buf_ch(out, '{');
        int ff = 1;
        buf_hex_field(out, "addr", f->addr, &ff);
        uint64_t end = i + 1 < n && arr[i + 1].addr > f->addr
                     ? arr[i + 1].addr : 0;
        if (end) {
            buf_hex_field(out, "end", end, &ff);
            buf_hex_field(out, "size", end - f->addr, &ff);
        }
        buf_key(out, "name", &ff);
        buf_json_str(out, (const uint8_t *)f->name, f->name_len);
        buf_bool_field(out, "symbol", f->has_name, &ff);
        emit_sources(out, f->source, &ff);
        buf_ch(out, '}');
        rows++;
        i++;
    }
    size_t next = i;
    while (name_len > 0 && next < n) {
        if (arr[next].name_len == name_len
            && memcmp(arr[next].name, name, name_len) == 0)
            break;
        next++;
    }
    int more = next < n;
    buf_lit(out, "],\"stop_reason\":");
    buf_ch(out, '"');
    buf_lit(out, more ? "page_limit" : "end");
    buf_ch(out, '"');
    if (more) {
        buf_lit(out, ",\"next_cursor\":\"");
        buf_hex(out, arr[next].addr);
        buf_ch(out, '"');
    }
    buf_ch(out, '}');
    free(arr);
    fmt_close_map(map, sz);
    return AN_OK;
}
