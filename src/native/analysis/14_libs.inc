/* Shared-library dependency and symbol/version resolution                  */
#include <dirent.h>

#define AN_MAX_DEPS 64u
#define AN_MAX_DEP_EXPORTS 131072u
#define AN_MAX_LIB_NAME 512u

typedef struct {
    int fd;
    int mapped;
    const uint8_t *map;
    size_t size;
    uint64_t dev;
    uint64_t ino;
} LibFile;

typedef struct {
    const uint8_t *map;
    size_t size;
    uint64_t phoff;
    uint16_t phentsize;
    uint16_t phnum;
    uint64_t shoff;
    uint16_t shentsize;
    uint16_t shnum;
    uint16_t shstrndx;
} LibElf;

typedef struct {
    const uint8_t *data;
    uint64_t size;
    uint64_t addr;
    uint64_t entsize;
    uint32_t type;
    uint32_t link;
    uint32_t info;
} LibSecView;

typedef struct {
    const uint8_t *name;
    size_t name_len;
    const uint8_t *version;
    size_t version_len;
    uint64_t value;
    uint64_t size;
    uint8_t type;
    uint8_t binding;
    uint8_t version_hidden;
} LibExport;

typedef struct {
    LibFile file;
    LibElf elf;
    char path[4096];
    const uint8_t *requested_by;
    size_t requested_by_len;
    uint8_t *req_name_copy;
    size_t depth;
    int found;
    int valid;
    int truncated;
    const uint8_t *soname;
    size_t soname_len;
    const uint8_t *dynstr;
    size_t dynstrsz;
    const uint8_t *versym;
    size_t versym_count;
    const uint8_t *verdef;
    size_t verdef_size;
    uint64_t verdef_count;
    const uint8_t *rpath;
    size_t rpath_len;
    const uint8_t *runpath;
    size_t runpath_len;
    uint64_t *needed;
    size_t nneeded, capneeded;
    LibExport *exports;
    size_t nexports, capexports;
} LibInfo;

typedef struct {
    LibInfo libs[AN_MAX_DEPS];
    size_t nlibs;
    size_t nexports_total;
    int truncated;
    int open_limit;
} DepSet;

static int lib_file_open(LibFile *lf, const char *path)
{
    memset(lf, 0, sizeof *lf);
    lf->fd = open(path, O_RDONLY | O_CLOEXEC);
    if (lf->fd < 0)
        return 0;
    struct stat st;
    if (fstat(lf->fd, &st) != 0 || !S_ISREG(st.st_mode)
        || st.st_size <= 0 || (uint64_t)st.st_size > (512ull << 20)) {
        close(lf->fd);
        lf->fd = -1;
        return 0;
    }
    lf->size = (size_t)st.st_size;
    lf->dev = (uint64_t)st.st_dev;
    lf->ino = (uint64_t)st.st_ino;
    void *m = mmap(NULL, lf->size, PROT_READ, MAP_PRIVATE, lf->fd, 0);
    if (m == MAP_FAILED) {
        close(lf->fd);
        lf->fd = -1;
        return 0;
    }
    lf->map = (const uint8_t *)m;
    lf->mapped = 1;
    return 1;
}

static void lib_file_close(LibFile *lf)
{
    if (lf->mapped && lf->map)
        munmap((void *)lf->map, lf->size);
    if (lf->fd >= 0)
        close(lf->fd);
    memset(lf, 0, sizeof *lf);
    lf->fd = -1;
}

static int lib_elf_parse_header(const LibFile *lf, LibElf *e)
{
    memset(e, 0, sizeof *e);
    if (!lf->map || lf->size < 64)
        return 0;
    const uint8_t *p = lf->map;
    if (p[0] != 0x7f || p[1] != 'E' || p[2] != 'L' || p[3] != 'F')
        return 0;
    if (p[4] != 2 || p[5] != 1 || p[6] != 1)
        return 0;
    if (rex_rd16(p + 18) != 62)
        return 0;
    e->map = p;
    e->size = lf->size;
    e->phoff = rex_rd64(p + 32);
    e->phentsize = (uint16_t)rex_rd16(p + 54);
    e->phnum = (uint16_t)rex_rd16(p + 56);
    e->shoff = rex_rd64(p + 40);
    e->shentsize = (uint16_t)rex_rd16(p + 58);
    e->shnum = (uint16_t)rex_rd16(p + 60);
    e->shstrndx = (uint16_t)rex_rd16(p + 62);
    if (e->phnum && (e->phentsize != 56
        || e->phoff > lf->size || (uint64_t)e->phnum * 56 > lf->size - e->phoff)) {
        e->phnum = 0;
    }
    if (e->shnum && (e->shentsize != 64
        || e->shoff > lf->size || (uint64_t)e->shnum * 64 > lf->size - e->shoff)) {
        e->shnum = 0;
    }
    if (e->shstrndx >= e->shnum)
        e->shstrndx = 0;
    return 1;
}

static const uint8_t *lib_section_entry(const LibElf *e, uint32_t idx)
{
    if (!e->shnum || idx >= e->shnum || !e->shentsize)
        return NULL;
    uint64_t off = e->shoff + (uint64_t)idx * e->shentsize;
    if (off > e->size || 64 > e->size - off)
        return NULL;
    return e->map + off;
}

static int lib_section_view(const LibElf *e, uint32_t idx, LibSecView *v)
{
    const uint8_t *p = lib_section_entry(e, idx);
    if (!p)
        return 0;
    uint64_t off = rex_rd64(p + 24);
    uint64_t size = rex_rd64(p + 32);
    if (off > e->size || size > e->size - off)
        return 0;
    v->data = e->map + off;
    v->size = size;
    v->addr = rex_rd64(p + 16);
    v->type = rex_rd32(p + 4);
    v->link = rex_rd32(p + 40);
    v->info = rex_rd32(p + 44);
    v->entsize = rex_rd64(p + 56);
    return 1;
}

static int lib_section_name_eq(const LibElf *e, uint32_t idx, const char *name)
{
    if (!e->shstrndx)
        return 0;
    const uint8_t *sh = lib_section_entry(e, idx);
    const uint8_t *shstr = lib_section_entry(e, e->shstrndx);
    if (!sh || !shstr)
        return 0;
    uint64_t str_off = rex_rd64(shstr + 24);
    uint64_t str_sz = rex_rd64(shstr + 32);
    if (str_off > e->size || str_sz > e->size - str_off)
        return 0;
    uint64_t noff = rex_rd32(sh);
    if (noff >= str_sz)
        return 0;
    size_t nl = strlen(name);
    return noff + nl <= str_sz && memcmp(e->map + str_off + noff, name, nl) == 0;
}

static int lib_find_section_name(const LibElf *e, const char *name, LibSecView *out)
{
    for (uint32_t i = 0; i < e->shnum; ++i) {
        if (!lib_section_name_eq(e, i, name))
            continue;
        if (lib_section_view(e, i, out))
            return 1;
    }
    return 0;
}

static int lib_phdr_load(const LibElf *e, uint32_t idx, uint64_t *vaddr,
                         uint64_t *off, uint64_t *filesz, uint64_t *memsz,
                         uint32_t *flags)
{
    if (idx >= e->phnum)
        return 0;
    uint64_t at = e->phoff + (uint64_t)idx * e->phentsize;
    if (at > e->size || 56 > e->size - at)
        return 0;
    const uint8_t *p = e->map + at;
    uint32_t type = rex_rd32(p);
    if (type != 1)
        return 0;
    uint64_t o = rex_rd64(p + 8);
    uint64_t va = rex_rd64(p + 16);
    uint64_t fs = rex_rd64(p + 32);
    uint64_t ms = rex_rd64(p + 40);
    if (fs > ms || ms > UINT64_MAX - va)
        return 0;
    if (fs && (o > e->size || fs > e->size - o))
        return 0;
    *vaddr = va;
    *off = o;
    *filesz = fs;
    *memsz = ms;
    *flags = rex_rd32(p + 4);
    return 1;
}

static int lib_va_to_off(const LibElf *e, uint64_t va, uint64_t *off_out)
{
    for (uint32_t i = 0; i < e->phnum; ++i) {
        uint64_t vaddr = 0, off = 0, filesz = 0, memsz = 0;
        uint32_t flags = 0;
        if (!lib_phdr_load(e, i, &vaddr, &off, &filesz, &memsz, &flags))
            continue;
        if (filesz == 0 || va < vaddr || va - vaddr >= filesz)
            continue;
        uint64_t rel = va - vaddr;
        if (off > e->size || rel > e->size - off)
            return 0;
        *off_out = off + rel;
        return 1;
    }
    return 0;
}

typedef struct {
    int have_phdr;
    uint64_t phoff;
    uint16_t phentsize;
    uint16_t phnum;
} LibDynamic;

static int lib_dynamic_view(const LibElf *e, LibSecView *dyn)
{
    if (lib_find_section_name(e, ".dynamic", dyn) || lib_find_section_name(e, ".dyn", dyn))
        return 1;
    for (uint32_t i = 0; i < e->phnum; ++i) {
        uint64_t at = e->phoff + (uint64_t)i * e->phentsize;
        if (at > e->size || 56 > e->size - at)
            return 0;
        const uint8_t *p = e->map + at;
        if (rex_rd32(p) != 2)
            continue;
        uint64_t off = rex_rd64(p + 8);
        uint64_t filesz = rex_rd64(p + 32);
        if (off > e->size || filesz > e->size - off)
            return 0;
        dyn->data = e->map + off;
        dyn->size = filesz;
        return 1;
    }
    return 0;
}

static int lib_dyn_find(const LibElf *e, uint64_t tag, uint64_t *val)
{
    LibSecView dyn;
    if (!lib_dynamic_view(e, &dyn))
        return 0;
    uint64_t n = dyn.size / 16;
    for (uint64_t i = 0; i < n; ++i) {
        const uint8_t *p = dyn.data + i * 16;
        uint64_t t = rex_rd64(p);
        if (t == tag) {
            if (val) *val = rex_rd64(p + 8);
            return 1;
        }
        if (t == 0)
            break;
    }
    return 0;
}

static void lib_reading_string(const uint8_t *strtab, size_t strsz,
                               uint64_t off, const uint8_t **s, size_t *sl)
{
    *s = (const uint8_t *)"";
    *sl = 0;
    if (!strtab || off >= strsz)
        return;
    const uint8_t *p = strtab + off;
    size_t max = strsz - (size_t)off;
    size_t n = 0;
    while (n < max && p[n]) n++;
    *s = p;
    *sl = n;
}

static int lib_version_for_export(const LibInfo *li, uint32_t symidx,
                                  const uint8_t **name, size_t *len,
                                  uint8_t *hidden)
{
    *name = (const uint8_t *)"";
    *len = 0;
    if (hidden) *hidden = 0;
    if (!li->versym || symidx >= li->versym_count || !li->verdef)
        return 0;
    uint16_t raw = rex_rd16(li->versym + (uint64_t)symidx * 2);
    if (hidden) *hidden = (raw & 0x8000u) != 0;
    uint16_t ver = raw & 0x7fffu;
    if (ver <= 1)
        return 0;
    uint64_t at = 0;
    for (uint64_t n = 0; n < li->verdef_count && at + 20 <= li->verdef_size; ++n) {
        const uint8_t *p = li->verdef + at;
        uint16_t ndx = rex_rd16(p + 4) & 0x7fffu;
        uint32_t aux = rex_rd32(p + 12);
        uint32_t next = rex_rd32(p + 16);
        if (ndx == ver && at + aux + 4 <= li->verdef_size) {
            uint32_t name_off = rex_rd32(li->verdef + at + aux);
            const uint8_t *s = NULL;
            size_t sl = 0;
            lib_reading_string(li->dynstr, li->dynstrsz, name_off, &s, &sl);
            if (sl) {
                *name = s;
                *len = sl;
                return 1;
            }
        }
        if (!next)
            break;
        at += next;
    }
    return 0;
}

static int lib_export_cmp(const void *a, const void *b)
{
    const LibExport *ea = a, *eb = b;
    size_t n = ea->name_len < eb->name_len ? ea->name_len : eb->name_len;
    int c = memcmp(ea->name, eb->name, n);
    if (c) return c;
    if (ea->name_len < eb->name_len) return -1;
    if (ea->name_len > eb->name_len) return 1;
    if (ea->version_len < eb->version_len) return -1;
    if (ea->version_len > eb->version_len) return 1;
    return 0;
}

static void lib_add_export(LibInfo *li, const uint8_t *tab, uint64_t i,
                           const uint8_t *strtab, size_t strsz)
{
    if (i >= 1000000)
        return;
    const uint8_t *p = tab + i * 24;
    uint8_t info = p[4];
    uint8_t ty = info & 15;
    uint8_t bind = info >> 4;
    uint16_t shndx = rex_rd16(p + 6);
    if (shndx == 0 || bind == 0 || ty == 3 || ty == 4)
        return;
    const uint8_t *nm = NULL;
    size_t nl = 0;
    lib_reading_string(strtab, strsz, rex_rd32(p), &nm, &nl);
    if (!nl || !nm)
        return;
    if (li->nexports >= 65536 || li->nexports >= AN_MAX_DEP_EXPORTS) {
        li->truncated = 1;
        return;
    }
    if (li->nexports == li->capexports) {
        size_t nc = li->capexports ? li->capexports * 2 : 64;
        LibExport *next = realloc(li->exports, nc * sizeof *next);
        if (!next) { li->truncated = 1; return; }
        li->exports = next;
        li->capexports = nc;
    }
    LibExport ex;
    memset(&ex, 0, sizeof ex);
    ex.name = nm;
    ex.name_len = nl;
    ex.value = rex_rd64(p + 8);
    ex.size = rex_rd64(p + 16);
    ex.type = ty;
    ex.binding = bind;
    lib_version_for_export(li, (uint32_t)i, &ex.version, &ex.version_len,
                           &ex.version_hidden);
    li->exports[li->nexports++] = ex;
}

static void lib_free_info(LibInfo *li)
{
    free(li->needed);
    free(li->exports);
    free(li->req_name_copy);
    lib_file_close(&li->file);
    memset(li, 0, sizeof *li);
}

static int lib_parse_file(LibInfo *li)
{
    if (!lib_elf_parse_header(&li->file, &li->elf))
        return 0;
    li->valid = 1;
    const LibElf *e = &li->elf;

    LibSecView dynstr;
    if (lib_find_section_name(e, ".dynstr", &dynstr)) {
        li->dynstr = dynstr.data;
        li->dynstrsz = (size_t)dynstr.size;
    } else {
        uint64_t va = 0, sz = 0;
        if (lib_dyn_find(e, 5, &va) && lib_dyn_find(e, 10, &sz)) {
            uint64_t off = 0;
            if (lib_va_to_off(e, va, &off) && off <= e->size && sz <= e->size - off) {
                li->dynstr = e->map + off;
                li->dynstrsz = (size_t)sz;
            }
        }
    }

    LibSecView dyn;
    if (lib_dynamic_view(e, &dyn)) {
        uint64_t n = dyn.size / 16;
        for (uint64_t i = 0; i < n; ++i) {
            const uint8_t *p = dyn.data + i * 16;
            uint64_t tag = rex_rd64(p);
            uint64_t val = rex_rd64(p + 8);
            if (tag == 0)
                break;
            if (tag == 1) {
                if (li->nneeded == li->capneeded) {
                    size_t nc = li->capneeded ? li->capneeded * 2 : 8;
                    if (nc > 256) { li->truncated = 1; break; }
                    uint64_t *next = realloc(li->needed, nc * sizeof *next);
                    if (!next) break;
                    li->needed = next;
                    li->capneeded = nc;
                }
                li->needed[li->nneeded++] = val;
            } else if (tag == 14) {
                lib_reading_string(li->dynstr, li->dynstrsz, val,
                                   &li->soname, &li->soname_len);
            } else if (tag == 15) {
                lib_reading_string(li->dynstr, li->dynstrsz, val,
                                   &li->rpath, &li->rpath_len);
            } else if (tag == 29) {
                lib_reading_string(li->dynstr, li->dynstrsz, val,
                                   &li->runpath, &li->runpath_len);
            }
        }
    }

    LibSecView versym, verdef;
    if (lib_find_section_name(e, ".gnu.version", &versym)
        && versym.size >= 2) {
        li->versym = versym.data;
        li->versym_count = (size_t)(versym.size / 2);
    } else {
        uint64_t v = 0;
        if (lib_dyn_find(e, 0x6ffffff0, &v)) {
            uint64_t off = 0;
            if (lib_va_to_off(e, v, &off) && off <= e->size) {
                li->versym = e->map + off;
                li->versym_count = (e->size - off) / 2;
            }
        }
    }
    if (lib_find_section_name(e, ".gnu.version_d", &verdef)) {
        li->verdef = verdef.data;
        li->verdef_size = (size_t)verdef.size;
        li->verdef_count = verdef.size / 20;
    } else {
        uint64_t v = 0, cnt = 0;
        if (lib_dyn_find(e, 0x6ffffffc, &v) && lib_dyn_find(e, 0x6ffffffd, &cnt)) {
            uint64_t off = 0;
            if (lib_va_to_off(e, v, &off) && off <= e->size) {
                li->verdef = e->map + off;
                li->verdef_size = (size_t)(e->size - off);
                li->verdef_count = cnt;
            }
        }
    }

    LibSecView symsec;
    const uint8_t *strtab = li->dynstr;
    size_t strsz = li->dynstrsz;
    uint64_t nsyms = 0;
    if (lib_find_section_name(e, ".dynsym", &symsec) && symsec.entsize == 24) {
        nsyms = symsec.size / 24;
        /* Resolve the .dynsym link to .dynstr when section headers expose it. */
        for (uint32_t si = 0; si < e->shnum; ++si) {
            if (!lib_section_name_eq(e, si, ".dynsym"))
                continue;
            const uint8_t *sh = lib_section_entry(e, si);
            if (!sh) continue;
            uint32_t link = rex_rd32(sh + 40);
            LibSecView ls;
            if (lib_section_view(e, link, &ls) && ls.type == 3) {
                strtab = ls.data;
                strsz = (size_t)ls.size;
            }
            break;
        }
        const uint8_t *tab = symsec.data;
        for (uint64_t i = 0; i < nsyms; ++i) {
            const uint8_t *p = tab + i * 24;
            uint8_t info = p[4];
            uint8_t ty = info & 15;
            uint8_t bind = info >> 4;
            uint16_t shndx = rex_rd16(p + 6);
            if (shndx == 0 || bind == 0 || ty == 3 || ty == 4)
                continue;
            const uint8_t *nm = NULL;
            size_t nl = 0;
            lib_reading_string(strtab, strsz, rex_rd32(p), &nm, &nl);
            if (!nl)
                continue;
            if (li->nexports >= 65536 || li->nexports >= AN_MAX_DEP_EXPORTS) {
                li->truncated = 1;
                break;
            }
            if (li->nexports == li->capexports) {
                size_t nc = li->capexports ? li->capexports * 2 : 64;
                LibExport *next = realloc(li->exports, nc * sizeof *next);
                if (!next) { li->truncated = 1; break; }
                li->exports = next;
                li->capexports = nc;
            }
            LibExport ex;
            memset(&ex, 0, sizeof ex);
            ex.name = nm;
            ex.name_len = nl;
            ex.value = rex_rd64(p + 8);
            ex.size = rex_rd64(p + 16);
            ex.type = ty;
            ex.binding = bind;
            lib_version_for_export(li, (uint32_t)i, &ex.version, &ex.version_len,
                                   &ex.version_hidden);
            li->exports[li->nexports++] = ex;
        }
        if (li->nexports > 1)
            qsort(li->exports, li->nexports, sizeof *li->exports, lib_export_cmp);
    } else {
        /* Sectionless fallback: DT_SYMTAB/DT_STRTAB plus DT_HASH or GNU_HASH. */
        uint64_t symva = 0, syment = 0, strva = 0, strsz_dyn = 0;
        if (lib_dyn_find(e, 6, &symva) && lib_dyn_find(e, 5, &strva)
            && lib_dyn_find(e, 10, &strsz_dyn)) {
            if (!lib_dyn_find(e, 11, &syment) || syment == 0) syment = 24;
            uint64_t symoff = 0, stroff = 0;
            if (syment == 24 && lib_va_to_off(e, symva, &symoff)
                && lib_va_to_off(e, strva, &stroff)
                && stroff <= e->size && strsz_dyn <= e->size - stroff) {
                uint64_t nsyms2 = 0;
                uint64_t hashva = 0;
                if (lib_dyn_find(e, 4, &hashva)) {
                    uint64_t hoff = 0;
                    if (lib_va_to_off(e, hashva, &hoff) && hoff + 8 <= e->size)
                        nsyms2 = rex_rd32(e->map + hoff + 4);
                } else {
                    uint64_t gnuva = 0;
                    if (lib_dyn_find(e, 0x6ffffef5, &gnuva)) {
                        uint64_t goff = 0;
                        if (lib_va_to_off(e, gnuva, &goff) && goff + 16 <= e->size) {
                            uint32_t nb = rex_rd32(e->map + goff);
                            uint32_t symoff0 = rex_rd32(e->map + goff + 4);
                            uint32_t bloom = rex_rd32(e->map + goff + 8);
                            uint64_t boff = goff + 16 + (uint64_t)bloom * 8;
                            uint64_t coff = boff + (uint64_t)nb * 4;
                            if (nb > 0 && nb < (1u << 20) && boff <= e->size
                                && (uint64_t)nb * 4 <= e->size - boff) {
                                uint32_t maxidx = 0;
                                for (uint32_t bi = 0; bi < nb; ++bi) {
                                    uint32_t idx = rex_rd32(e->map + boff + bi * 4);
                                    if (!idx || idx < symoff0) continue;
                                    uint64_t chain_pos = 0;
                                    while (idx < 1000000) {
                                        uint64_t cpos = coff + (uint64_t)(idx - symoff0 + chain_pos) * 4;
                                        if (cpos + 4 > e->size) break;
                                        uint32_t cv = rex_rd32(e->map + cpos);
                                        if (idx > maxidx) maxidx = idx;
                                        if (cv & 1u) break;
                                        idx++;
                                        chain_pos++;
                                    }
                                }
                                nsyms2 = maxidx ? (uint64_t)maxidx + 1 : symoff0;
                            }
                        }
                    }
                    if (!nsyms2 && e->size > symoff)
                        nsyms2 = (e->size - symoff) / 24;
                    if (nsyms2 > 1000000) nsyms2 = 1000000;
                }
                if (symoff > e->size) nsyms2 = 0;
                else if (nsyms2 > (e->size - symoff) / 24)
                    nsyms2 = (e->size - symoff) / 24;
                const uint8_t *tab = e->map + symoff;
                const uint8_t *str = e->map + stroff;
                for (uint64_t i = 0; i < nsyms2; ++i)
                    lib_add_export(li, tab, i, str, (size_t)strsz_dyn);
                if (li->nexports > 1)
                    qsort(li->exports, li->nexports, sizeof *li->exports, lib_export_cmp);
            }
        }
    }
    (void)nsyms;
    return 1;
}

static const LibExport *lib_lookup_export(const LibInfo *li,
                                          const uint8_t *name, size_t name_len,
                                          const uint8_t *req_ver, size_t req_ver_len,
                                          int *version_matched)
{
    if (version_matched) *version_matched = 0;
    if (!li->valid || !li->nexports)
        return NULL;
    size_t lo = 0, hi = li->nexports;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        const LibExport *e = &li->exports[mid];
        size_t n = e->name_len < name_len ? e->name_len : name_len;
        int c = memcmp(e->name, name, n);
        if (!c) {
            if (e->name_len < name_len) c = -1;
            else if (e->name_len > name_len) c = 1;
        }
        if (c < 0) lo = mid + 1; else hi = mid;
    }
    const LibExport *fallback = NULL;
    while (lo < li->nexports) {
        const LibExport *e = &li->exports[lo];
        if (e->name_len != name_len || memcmp(e->name, name, name_len) != 0)
            break;
        if (!req_ver || !req_ver_len) {
            if (!e->version_len || !fallback) {
                if (version_matched) *version_matched = 1;
                return e;
            }
            fallback = e;
        } else if (e->version_len == req_ver_len
                   && memcmp(e->version, req_ver, req_ver_len) == 0) {
            if (version_matched) *version_matched = 1;
            return e;
        } else if (!e->version_len && !fallback) {
            fallback = e;
        }
        lo++;
    }
    if (fallback) {
        if (version_matched) *version_matched = (!req_ver || !req_ver_len);
        return fallback;
    }
    return NULL;
}

static int lib_expand_origin(const char *dir, const uint8_t *entry, size_t entry_len,
                             char *out, size_t out_cap)
{
    size_t o = 0;
    for (size_t i = 0; i < entry_len && o + 1 < out_cap;) {
        if (entry[i] == '$' && i + 7 <= entry_len
            && memcmp(entry + i, "$ORIGIN", 7) == 0) {
            size_t dl = strlen(dir);
            if (o + dl >= out_cap) return 0;
            memcpy(out + o, dir, dl);
            o += dl;
            i += 7;
        } else if (entry[i] == '$' && i + 9 <= entry_len
                   && memcmp(entry + i, "${ORIGIN}", 9) == 0) {
            size_t dl = strlen(dir);
            if (o + dl >= out_cap) return 0;
            memcpy(out + o, dir, dl);
            o += dl;
            i += 9;
        } else if ((entry[i] == '$' && i + 4 <= entry_len
                    && memcmp(entry + i, "$LIB", 4) == 0)
                   || (entry[i] == '$' && i + 6 <= entry_len
                       && memcmp(entry + i, "${LIB}", 6) == 0)) {
            const char *lib = "lib64";
            size_t ll = strlen(lib);
            size_t adv = entry[i + 1] == '{' ? 6 : 4;
            if (o + ll >= out_cap) return 0;
            memcpy(out + o, lib, ll);
            o += ll;
            i += adv;
        } else if ((entry[i] == '$' && i + 9 <= entry_len
                    && memcmp(entry + i, "$PLATFORM", 9) == 0)
                   || (entry[i] == '$' && i + 11 <= entry_len
                       && memcmp(entry + i, "${PLATFORM}", 11) == 0)) {
            const char *plat = "x86_64";
            size_t pl = strlen(plat);
            size_t adv = entry[i + 1] == '{' ? 11 : 9;
            if (o + pl >= out_cap) return 0;
            memcpy(out + o, plat, pl);
            o += pl;
            i += adv;
        } else {
            out[o++] = (char)entry[i++];
        }
    }
    out[o] = 0;
    return o > 0;
}

static int lib_try_path(const char *dir, const char *name, char *out, size_t out_cap)
{
    if (!dir || !*dir)
        return 0;
    size_t dl = strlen(dir);
    size_t nl = strlen(name);
    if (dl + 1 + nl + 1 > out_cap)
        return 0;
    memcpy(out, dir, dl);
    out[dl] = '/';
    memcpy(out + dl + 1, name, nl);
    out[dl + 1 + nl] = 0;
    return access(out, R_OK) == 0;
}

static int lib_search_in_colon_path(const uint8_t *path, size_t path_len,
                                    const char *origin_dir, const char *name,
                                    char *out, size_t out_cap)
{
    if (!path || !path_len)
        return 0;
    size_t start = 0;
    while (start <= path_len) {
        size_t end = start;
        while (end < path_len && path[end] != ':') end++;
        size_t len = end - start;
        if (len > 0) {
            char expanded[2048];
            if (lib_expand_origin(origin_dir, path + start, len,
                                  expanded, sizeof expanded)
                && lib_try_path(expanded, name, out, out_cap))
                return 1;
        }
        if (end == path_len) break;
        start = end + 1;
    }
    return 0;
}

static char lib_conf_buf[8192];
static const char *lib_conf_dirs[64];
static int lib_conf_count = -1;

static void lib_conf_add_line(const char *line, size_t len)
{
    while (len && (line[0] == ' ' || line[0] == '\t')) { line++; len--; }
    while (len && (line[len - 1] == '\r' || line[len - 1] == '\n'
                   || line[len - 1] == ' ' || line[len - 1] == '\t')) len--;
    if (!len || line[0] == '#')
        return;
    if (len >= 7 && memcmp(line, "include", 7) == 0)
        return;
    if (lib_conf_count < 0 || lib_conf_count >= 64)
        return;
    size_t used = strlen(lib_conf_buf);
    if (used + len + 1 >= sizeof lib_conf_buf)
        return;
    memcpy(lib_conf_buf + used, line, len);
    lib_conf_buf[used + len] = 0;
    lib_conf_dirs[lib_conf_count++] = lib_conf_buf + used;
}

static void lib_conf_read_file(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) return;
    char line[1024];
    while (fgets(line, sizeof line, f)) {
        size_t n = strlen(line);
        lib_conf_add_line(line, n);
    }
    fclose(f);
}

static void lib_conf_load(void)
{
    if (lib_conf_count >= 0)
        return;
    lib_conf_count = 0;
    lib_conf_read_file("/etc/ld.so.conf");
    DIR *d = opendir("/etc/ld.so.conf.d");
    if (d) {
        struct dirent *ent;
        while ((ent = readdir(d)) != NULL) {
            size_t n = strlen(ent->d_name);
            if (n < 6 || memcmp(ent->d_name + n - 5, ".conf", 5) != 0)
                continue;
            char path[1024];
            snprintf(path, sizeof path, "/etc/ld.so.conf.d/%s", ent->d_name);
            lib_conf_read_file(path);
        }
        closedir(d);
    }
}

typedef struct {
    char *key;
    char *value;
} LibCacheEnt;

static LibCacheEnt *lib_cache_ents;
static size_t lib_cache_n, lib_cache_cap;
static int lib_cache_loaded;

static void lib_ld_cache_load(void)
{
    if (lib_cache_loaded)
        return;
    lib_cache_loaded = 1;
    LibFile lf;
    if (!lib_file_open(&lf, "/etc/ld.so.cache"))
        return;
    const uint8_t *m = lf.map;
    size_t sz = lf.size;
    if (sz < 48 || memcmp(m, "glibc-ld.so.cache1.1", 20) != 0) {
        lib_file_close(&lf);
        return;
    }
    uint32_t nlibs = rex_rd32(m + 20);
    uint32_t len_strings = rex_rd32(m + 24);
    uint64_t tab_off = 48;
    uint64_t str_off = tab_off + (uint64_t)nlibs * 24;
    if (nlibs > 1000000u) nlibs = 1000000u;
    if (str_off > sz || str_off + len_strings > sz) {
        lib_file_close(&lf);
        return;
    }
    for (uint32_t i = 0; i < nlibs; ++i) {
        const uint8_t *e = m + tab_off + (uint64_t)i * 24;
        int32_t flags = (int32_t)rex_rd32(e);
        uint32_t key = rex_rd32(e + 4);
        uint32_t val = rex_rd32(e + 8);
        (void)flags;
        if (key < str_off || key >= str_off + len_strings
            || val < str_off || val >= str_off + len_strings)
            continue;
        const char *ks = (const char *)(m + key);
        const char *vs = (const char *)(m + val);
        size_t krem = (size_t)(str_off + len_strings - key);
        size_t vrem = (size_t)(str_off + len_strings - val);
        if (!memchr(ks, 0, krem) || !memchr(vs, 0, vrem))
            continue;
        if (!*ks || !*vs)
            continue;
        if (lib_cache_n >= 65536)
            break;
        if (lib_cache_n == lib_cache_cap) {
            size_t nc = lib_cache_cap ? lib_cache_cap * 2 : 256;
            if (nc > 65536) nc = 65536;
            LibCacheEnt *next = realloc(lib_cache_ents, nc * sizeof *next);
            if (!next) break;
            lib_cache_ents = next;
            lib_cache_cap = nc;
        }
        char *kd = strdup(ks);
        char *vd = strdup(vs);
        if (!kd || !vd) { free(kd); free(vd); break; }
        lib_cache_ents[lib_cache_n++] = (LibCacheEnt){ kd, vd };
    }
    lib_file_close(&lf);
}

static int lib_ld_cache_lookup(const char *name, char *out, size_t out_cap)
{
    if (!name || !*name)
        return 0;
    lib_ld_cache_load();
    for (size_t i = 0; i < lib_cache_n; ++i) {
        if (strcmp(lib_cache_ents[i].key, name) != 0)
            continue;
        size_t vl = strlen(lib_cache_ents[i].value);
        if (vl + 1 > out_cap)
            continue;
        memcpy(out, lib_cache_ents[i].value, vl + 1);
        if (access(out, R_OK) == 0)
            return 1;
    }
    return 0;
}

static int lib_resolve_needed(const char *req_path, const uint8_t *rpath,
                              size_t rpath_len, const uint8_t *runpath,
                              size_t runpath_len, const char *needed,
                              char *out, size_t out_cap)
{
    if (!needed || !*needed)
        return 0;
    if (strchr(needed, '/')) {
        if (strlen(needed) + 1 > out_cap) return 0;
        snprintf(out, out_cap, "%s", needed);
        return access(out, R_OK) == 0;
    }
    char origin_dir[4096];
    const char *slash = strrchr(req_path, '/');
    if (slash) {
        size_t dl = (size_t)(slash - req_path);
        if (dl >= sizeof origin_dir) dl = sizeof origin_dir - 1;
        memcpy(origin_dir, req_path, dl);
        origin_dir[dl] = 0;
        if (dl == 0) { origin_dir[0] = '/'; origin_dir[1] = 0; }
    } else {
        snprintf(origin_dir, sizeof origin_dir, ".");
    }
    if ((!runpath || !runpath_len) && rpath && rpath_len
        && lib_search_in_colon_path(rpath, rpath_len, origin_dir, needed, out, out_cap))
        return 1;
    const char *ld = getenv("LD_LIBRARY_PATH");
    if (ld && *ld
        && lib_search_in_colon_path((const uint8_t *)ld, strlen(ld),
                                    origin_dir, needed, out, out_cap))
        return 1;
    if (runpath && runpath_len
        && lib_search_in_colon_path(runpath, runpath_len, origin_dir, needed, out, out_cap))
        return 1;
    if (lib_ld_cache_lookup(needed, out, out_cap))
        return 1;
    lib_conf_load();
    for (int i = 0; i < lib_conf_count; ++i) {
        if (lib_try_path(lib_conf_dirs[i], needed, out, out_cap))
            return 1;
    }
    static const char *const defaults[] = {
        "/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu",
        "/lib64", "/usr/lib64", "/usr/local/lib64", "/usr/local/lib",
        "/lib", "/usr/lib",
    };
    for (size_t i = 0; i < sizeof defaults / sizeof defaults[0]; ++i) {
        if (lib_try_path(defaults[i], needed, out, out_cap))
            return 1;
    }
    return 0;
}

static void depset_free(DepSet *ds)
{
    for (size_t i = 0; i < ds->nlibs; ++i)
        lib_free_info(&ds->libs[i]);
    memset(ds, 0, sizeof *ds);
}

static LibInfo *depset_find(DepSet *ds, const char *path,
                            uint64_t dev, uint64_t ino)
{
    for (size_t i = 0; i < ds->nlibs; ++i) {
        if (ds->libs[i].found && ds->libs[i].file.dev == dev && ds->libs[i].file.ino == ino)
            return &ds->libs[i];
        if (strcmp(ds->libs[i].path, path) == 0)
            return &ds->libs[i];
    }
    return NULL;
}

static int depset_build(DepSet *ds)
{
    memset(ds, 0, sizeof *ds);
    load_dynamic();
    const uint8_t *main_rpath = NULL, *main_runpath = NULL;
    size_t main_rpath_len = 0, main_runpath_len = 0;
    if (G.dyn.has_rpath) {
        main_rpath = dyn_str(G.dyn.rpath_off, &main_rpath_len);
    }
    if (G.dyn.has_runpath) {
        main_runpath = dyn_str(G.dyn.runpath_off, &main_runpath_len);
    }
    char req_path[4096];
    int have_req = G.path_len < sizeof req_path;
    if (have_req) {
        memcpy(req_path, G.path, G.path_len);
        req_path[G.path_len] = 0;
    }
    const uint8_t *main_needed[256];
    size_t main_needed_len[256];
    size_t nmain = 0;
    if (G.dyn.loaded && G.dyn.strtab) {
        for (size_t i = 0; i < G.dyn.nneeded && nmain < 256; ++i) {
            const uint8_t *s = NULL;
            size_t sl = 0;
            str_at(G.dyn.strtab, (size_t)G.dyn.strsz, G.dyn.needed[i], &s, &sl);
            if (sl) {
                main_needed[nmain] = s;
                main_needed_len[nmain] = sl;
                nmain++;
            }
        }
    }
    /* Depth-first queue: entries already have parents recorded. */
    for (size_t idx = 0; idx <= ds->nlibs && idx < AN_MAX_DEPS; ++idx) {
        const uint8_t *req_rpath = NULL, *req_runpath = NULL;
        size_t req_rpath_len = 0, req_runpath_len = 0;
        const char *base_path = req_path;
        const uint8_t *parents = NULL;
        size_t parent_lens = 0;
        size_t needed_count = nmain;
        (void)parents; (void)parent_lens;
        char lib_path_tmp[4096];
        if (idx > 0) {
            const LibInfo *li = &ds->libs[idx - 1];
            if (!li->found || !li->valid)
                continue;
            size_t pl = strlen(li->path);
            if (pl >= sizeof lib_path_tmp) continue;
            memcpy(lib_path_tmp, li->path, pl + 1);
            base_path = lib_path_tmp;
            req_rpath = li->rpath;
            req_rpath_len = li->rpath_len;
            req_runpath = li->runpath;
            req_runpath_len = li->runpath_len;
            needed_count = li->nneeded;
        }
        /* For idx==0 iterate main deps; for idx>0 iterate lib idx-1 deps. */
        const LibInfo *req_li = idx > 0 ? &ds->libs[idx - 1] : NULL;
        if (idx > 0 && (!req_li->found || !req_li->valid))
            continue;
        for (size_t k = 0; k < needed_count; ++k) {
            const uint8_t *ns = NULL;
            size_t nlen = 0;
            if (idx == 0) {
                ns = main_needed[k];
                nlen = main_needed_len[k];
            } else {
                lib_reading_string(req_li->dynstr, req_li->dynstrsz,
                                   req_li->needed[k], &ns, &nlen);
            }
            if (!nlen || nlen >= AN_MAX_LIB_NAME)
                continue;
            char name[AN_MAX_LIB_NAME];
            memcpy(name, ns, nlen);
            name[nlen] = 0;
            char resolved[4096];
            const uint8_t *rp = idx == 0 ? main_rpath : req_rpath;
            size_t rpl = idx == 0 ? main_rpath_len : req_rpath_len;
            const uint8_t *rup = idx == 0 ? main_runpath : req_runpath;
            size_t rupl = idx == 0 ? main_runpath_len : req_runpath_len;
            if (!lib_resolve_needed(base_path, rp, rpl, rup, rupl, name,
                                    resolved, sizeof resolved)) {
                if (ds->nlibs >= AN_MAX_DEPS) {
                    ds->truncated = 1;
                    break;
                }
                LibInfo *ni = &ds->libs[ds->nlibs++];
                memset(ni, 0, sizeof *ni);
                ni->file.fd = -1;
                strncpy(ni->path, name, sizeof ni->path - 1);
                ni->found = 0;
                size_t rl = strlen(name);
                ni->req_name_copy = malloc(rl + 1);
                if (ni->req_name_copy) {
                    memcpy(ni->req_name_copy, name, rl + 1);
                    ni->requested_by = ni->req_name_copy;
                    ni->requested_by_len = rl;
                }
                if (idx > 0 && req_li->soname_len) {
                    ni->requested_by = req_li->soname;
                    ni->requested_by_len = req_li->soname_len;
                } else if (idx > 0) {
                    ni->requested_by = (const uint8_t *)req_li->path;
                    ni->requested_by_len = strlen(req_li->path);
                } else {
                    ni->requested_by = (const uint8_t *)"main";
                    ni->requested_by_len = 4;
                }
                continue;
            }
            size_t rl = strlen(resolved);
            if (rl >= sizeof ds->libs[0].path) continue;
            if (ds->nlibs >= AN_MAX_DEPS) {
                ds->truncated = 1;
                break;
            }
            LibInfo *ni = &ds->libs[ds->nlibs];
            memset(ni, 0, sizeof *ni);
            ni->file.fd = -1;
            if (!lib_file_open(&ni->file, resolved)) {
                strncpy(ni->path, resolved, sizeof ni->path - 1);
                ni->found = 0;
                ds->nlibs++;
                continue;
            }
            if (depset_find(ds, resolved, ni->file.dev, ni->file.ino)) {
                lib_file_close(&ni->file);
                continue;
            }
            memcpy(ni->path, resolved, rl + 1);
            ni->found = 1;
            ni->depth = idx == 0 ? 0 : req_li->depth + 1;
            if (idx > 0 && req_li->soname_len) {
                ni->requested_by = req_li->soname;
                ni->requested_by_len = req_li->soname_len;
            } else if (idx > 0) {
                ni->requested_by = (const uint8_t *)req_li->path;
                ni->requested_by_len = strlen(req_li->path);
            } else {
                ni->requested_by = (const uint8_t *)"main";
                ni->requested_by_len = 4;
            }
            if (!lib_parse_file(ni)) {
                ni->valid = 0;
            }
            ds->nlibs++;
            if (ni->nexports > AN_MAX_DEP_EXPORTS - ds->nexports_total) {
                ds->truncated = 1;
            } else {
                ds->nexports_total += ni->nexports;
            }
            if (ds->nlibs >= AN_MAX_DEPS) {
                ds->truncated = 1;
                break;
            }
        }
        if (idx >= ds->nlibs)
            break;
    }
    (void)req_path;
    return 1;
}

static int emit_deps_query(Buf *out, uint64_t limit)
{
    if (limit == 0 || limit > 256)
        limit = 64;
    DepSet ds;
    if (!depset_build(&ds)) {
        depset_free(&ds);
        return AN_ERR_OOM;
    }
    buf_lit(out, "{\"schema_version\":1,\"items\":[");
    uint64_t rows = 0;
    int truncated = ds.truncated;
    for (size_t i = 0; i < ds.nlibs; ++i) {
        const LibInfo *li = &ds.libs[i];
        if (rows >= limit) { truncated = 1; break; }
        if (rows) buf_ch(out, ',');
        buf_ch(out, '{');
        int f = 1;
        const char *disp_name = li->valid && li->soname_len
            ? (const char *)li->soname : li->path;
        size_t disp_len = li->valid && li->soname_len
            ? li->soname_len : strlen(li->path);
        buf_str_field(out, "name", (const uint8_t *)disp_name, disp_len, &f);
        buf_str_field(out, "path", (const uint8_t *)li->path,
                      strlen(li->path), &f);
        buf_bool_field(out, "found", li->found, &f);
        buf_bool_field(out, "valid", li->valid, &f);
        if (li->requested_by)
            buf_str_field(out, "requested_by", li->requested_by,
                          li->requested_by_len, &f);
        buf_dec_field(out, "depth", li->depth, &f);
        if (li->valid) {
            if (li->soname_len)
                buf_str_field(out, "soname", li->soname, li->soname_len, &f);
            buf_dec_field(out, "exports", li->nexports, &f);
            uint64_t versioned = 0;
            for (size_t k = 0; k < li->nexports; ++k)
                if (li->exports[k].version_len) versioned++;
            buf_dec_field(out, "versioned_exports", versioned, &f);
            if (li->nneeded) {
                buf_key(out, "needed", &f);
                buf_ch(out, '[');
                for (size_t k = 0; k < li->nneeded; ++k) {
                    if (k) buf_ch(out, ',');
                    const uint8_t *ns = NULL;
                    size_t nl = 0;
                    lib_reading_string(li->dynstr, li->dynstrsz,
                                       li->needed[k], &ns, &nl);
                    buf_json_str(out, ns, nl);
                }
                buf_ch(out, ']');
            }
            if (li->truncated)
                buf_bool_field(out, "truncated", 1, &f);
        }
        buf_ch(out, '}');
        rows++;
    }
    buf_lit(out, "],\"count\":");
    buf_dec(out, rows);
    buf_lit(out, ",\"truncated\":");
    buf_lit(out, truncated ? "true" : "false");
    buf_ch(out, '}');
    depset_free(&ds);
    return AN_OK;
}

static int main_dynsym_view(const RexSec **symsec_out, const uint8_t **tab_out,
                            uint64_t *count_out, const uint8_t **strtab_out,
                            uint64_t *strsz_out)
{
    load_sections();
    uint32_t syment = elf_sym_entsize();
    if (G.sec_valid && G.secs) {
        for (size_t si = 0; si < G.shnum; ++si) {
            const RexSec *ss = &G.secs[si];
            if (ss->type != 11 || ss->entsize != syment
                || ss->off > G.size || ss->size > G.size - ss->off)
                continue;
            const RexSec *strsec = section_by_index(ss->link);
            if (!strsec || strsec->type != 3 || strsec->off > G.size
                || strsec->size > G.size - strsec->off)
                continue;
            *symsec_out = ss;
            *tab_out = G.map + ss->off;
            *count_out = ss->size / syment;
            *strtab_out = G.map + strsec->off;
            *strsz_out = strsec->size;
            return 1;
        }
    }
    load_dynamic();
    if (G.dyn.symtab_va && G.dyn.strtab && G.dyn.syment == syment) {
        uint64_t off = 0, avail = 0;
        if (va_to_file(G.dyn.symtab_va, &off, &avail) && avail >= syment) {
            uint64_t count = avail / syment;
            /* Bound dynamic fallback using DT_HASH nchain when present. */
            for (size_t i = 0; i < G.dyn.count; ++i) {
                if (G.dyn.entries[i].tag == 4) {
                    uint64_t hoff = 0, havail = 0;
                    if (va_to_file(G.dyn.entries[i].val, &hoff, &havail) && havail >= 8) {
                        uint64_t nchain = rex_rd32(G.map + hoff + 4);
                        if (nchain > 0 && nchain < count) count = nchain;
                    }
                    break;
                }
            }
            *symsec_out = NULL;
            *tab_out = G.map + off;
            *count_out = count;
            *strtab_out = G.dyn.strtab;
            *strsz_out = G.dyn.strsz;
            return 1;
        }
    }
    return 0;
}

static int emit_resolve_query(Buf *out, uint64_t cursor, uint64_t limit,
                              const uint8_t *filter, size_t filter_len)
{
    if (limit == 0 || limit > 256)
        limit = 64;
    const RexSec *symsec = NULL;
    const uint8_t *tab = NULL;
    uint64_t count = 0;
    const uint8_t *strtab = NULL;
    uint64_t strsz = 0;
    if (!main_dynsym_view(&symsec, &tab, &count, &strtab, &strsz)) {
        buf_lit(out, "{\"schema_version\":1,\"items\":[],\"stop_reason\":\"end\",\"truncated\":false}");
        return AN_OK;
    }
    if (cursor > count)
        return AN_ERR_CURSOR;
    DepSet ds;
    if (!depset_build(&ds)) {
        depset_free(&ds);
        return AN_ERR_OOM;
    }
    buf_lit(out, "{\"schema_version\":1,\"items\":[");
    uint64_t rows = 0;
    uint64_t next_cursor = 0;
    int has_next = 0;
    int truncated = ds.truncated;
    for (uint64_t i = cursor; i < count; ++i) {
        const uint8_t *p = tab + i * 24;
        uint16_t shndx = rex_rd16(p + 6);
        uint8_t info = p[4];
        uint8_t ty = info & 15;
        uint8_t bind = info >> 4;
        if (shndx != 0 || ty == 3 || ty == 4 || bind == 0)
            continue;
        const uint8_t *nm = NULL;
        size_t nl = 0;
        lib_reading_string(strtab, (size_t)strsz, rex_rd32(p), &nm, &nl);
        if (!nl)
            continue;
        if (filter_len) {
            if (nl < filter_len)
                continue;
            int fmatch = 0;
            for (size_t k = 0; k + filter_len <= nl; ++k) {
                if (memcmp(nm + k, filter, filter_len) == 0) { fmatch = 1; break; }
            }
            if (!fmatch)
                continue;
        }
        if (rows >= limit) {
            has_next = 1;
            next_cursor = i;
            break;
        }
        int has_ver = 0;
        const uint8_t *req_ver = NULL;
        size_t req_ver_len = 0;
        if (!symsec || symsec->type == 11)
            version_for((uint32_t)i, &has_ver, &req_ver, &req_ver_len);
        if (!has_ver) { req_ver = NULL; req_ver_len = 0; }
        const LibInfo *hit_lib = NULL;
        const LibExport *hit_exp = NULL;
        int version_matched = 0;
        for (size_t li = 0; li < ds.nlibs; ++li) {
            const LibInfo *needle = &ds.libs[li];
            int vm = 0;
            const LibExport *ex = lib_lookup_export(needle, nm, nl,
                                                    req_ver, req_ver_len, &vm);
            if (!ex)
                continue;
            if (!hit_exp || (vm && !version_matched)) {
                hit_lib = needle;
                hit_exp = ex;
                version_matched = vm;
            }
            if (vm)
                break;
        }
        if (rows) buf_ch(out, ',');
        buf_ch(out, '{');
        int f = 1;
        buf_str_field(out, "name", nm, nl, &f);
        buf_dec_field(out, "symbol_index", i, &f);
        buf_dec_field(out, "symbol_type", ty, &f);
        buf_dec_field(out, "binding", bind, &f);
        if (req_ver_len)
            buf_str_field(out, "version_required", req_ver, req_ver_len, &f);
        buf_bool_field(out, "resolved", hit_exp != NULL, &f);
        if (hit_exp) {
            buf_str_field(out, "library", hit_lib->soname_len ? hit_lib->soname
                              : (const uint8_t *)hit_lib->path,
                          hit_lib->soname_len ? hit_lib->soname_len
                              : strlen(hit_lib->path), &f);
            buf_str_field(out, "path", (const uint8_t *)hit_lib->path,
                          strlen(hit_lib->path), &f);
            if (hit_exp->version_len)
                buf_str_field(out, "version_found", hit_exp->version,
                              hit_exp->version_len, &f);
            if (req_ver_len)
                buf_bool_field(out, "version_matched", version_matched, &f);
            if (req_ver_len && !version_matched) {
                buf_bool_field(out, "version_mismatch", 1, &f);
                buf_key(out, "diagnostic", &f);
                buf_json_cstr(out, "version_mismatch", 16);
                for (size_t oi = 0; oi < hit_lib->nexports; ++oi) {
                    const LibExport *oe = &hit_lib->exports[oi];
                    if (oe->name_len == nl && memcmp(oe->name, nm, nl) == 0
                        && oe->version_len && oe->version_len != req_ver_len) {
                        buf_str_field(out, "version_available", oe->version,
                                      oe->version_len, &f);
                        break;
                    }
                }
            }
            buf_hex_field(out, "symbol_value", hit_exp->value, &f);
            buf_hex_field(out, "symbol_size", hit_exp->size, &f);
            const char *tystr = hit_exp->type == 2 ? "func"
                : hit_exp->type == 1 ? "object"
                : hit_exp->type == 10 ? "ifunc" : "other";
            buf_key(out, "resolved_type", &f);
            buf_json_cstr(out, tystr, strlen(tystr));
        }
        if (!hit_exp && req_ver_len) {
            buf_key(out, "diagnostic", &f);
            buf_json_cstr(out, "unresolved_versioned_symbol", 26);
        }
        buf_ch(out, '}');
        rows++;
    }
    buf_lit(out, "],\"stop_reason\":");
    buf_ch(out, '"');
    buf_lit(out, has_next ? "page_limit" : "end");
    buf_ch(out, '"');
    if (has_next) {
        buf_lit(out, ",\"next_cursor\":\"");
        buf_hex(out, next_cursor);
        buf_ch(out, '"');
    }
    buf_lit(out, ",\"truncated\":");
    buf_lit(out, truncated ? "true" : "false");
    buf_ch(out, '}');
    depset_free(&ds);
    return AN_OK;
}
