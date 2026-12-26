#define _GNU_SOURCE
#include "rex_common.h"
#include <capstone/capstone.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

/* Negative result codes shared with the Blood wrapper. */
enum {
    AN_OK = 0,
    AN_ERR_IO = -1,
    AN_ERR_NOT_REGULAR = -2,
    AN_ERR_TRUNCATED = -3,
    AN_ERR_NOT_ELF = -4,
    AN_ERR_UNSUPPORTED = -5,
    AN_ERR_HEADER = -6,
    AN_ERR_ARGS = -7,
    AN_ERR_CURSOR = -8,
    AN_ERR_OOM = -9,
    AN_ERR_QUERY = -10,
    AN_ERR_NOT_FOUND = -11,
    AN_ERR_UNMAPPED = -12,
    AN_ERR_ZERO_FILL = -13,
    AN_ERR_AMBIGUOUS = -14,
};

#define AN_MAX_PAGE 4096u
#define AN_MAX_CALLGRAPH_DEPTH 8u
#define AN_MAX_CFG_BLOCKS 4096u
#define AN_MAX_CFG_INSNS 65536u
#define AN_MAX_CFG_BYTES 262144u
#define AN_MAX_XREFS 4096u

/* Output buffer                                                             */

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
    int failed;
} Buf;

static Buf g_out;

static void buf_reset(Buf *b)
{
    b->len = 0;
    b->failed = 0;
}

static void buf_reserve(Buf *b, size_t add)
{
    if (b->failed)
        return;
    if (add > SIZE_MAX - b->len) {
        b->failed = 1;
        return;
    }
    size_t need = b->len + add;
    if (need <= b->cap)
        return;
    size_t cap = b->cap ? b->cap : 4096;
    while (cap < need) {
        if (cap > SIZE_MAX / 2) {
            cap = need;
            break;
        }
        cap *= 2;
    }
    uint8_t *next = realloc(b->data, cap);
    if (!next) {
        b->failed = 1;
        return;
    }
    b->data = next;
    b->cap = cap;
}

static void buf_put(Buf *b, const void *p, size_t n)
{
    if (!n)
        return;
    buf_reserve(b, n);
    if (b->failed)
        return;
    memcpy(b->data + b->len, p, n);
    b->len += n;
}

static void buf_lit(Buf *b, const char *s)
{
    buf_put(b, s, strlen(s));
}

static void buf_ch(Buf *b, char c)
{
    buf_reserve(b, 1);
    if (b->failed)
        return;
    b->data[b->len++] = (uint8_t)c;
}

static void buf_dec(Buf *b, uint64_t v)
{
    char tmp[20];
    int n = 0;
    do {
        tmp[n++] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    buf_reserve(b, (size_t)n);
    if (b->failed)
        return;
    while (n > 0)
        b->data[b->len++] = (uint8_t)tmp[--n];
}

static void buf_i64(Buf *b, int64_t v)
{
    if (v < 0) {
        buf_ch(b, '-');
        buf_dec(b, (uint64_t)(-(v + 1)) + 1);
    } else {
        buf_dec(b, (uint64_t)v);
    }
}

static void buf_hex(Buf *b, uint64_t v)
{
    static const char digits[] = "0123456789abcdef";
    unsigned top = v ? (63u - (unsigned)__builtin_clzll(v)) >> 2 : 0;
    char tmp[18];
    tmp[0] = '0';
    tmp[1] = 'x';
    int n = 2;
    for (unsigned k = top + 1; k-- > 0;)
        tmp[n++] = digits[(v >> (k * 4)) & 15];
    buf_put(b, tmp, (size_t)n);
}

static void buf_hex_str(Buf *b, uint64_t v)
{
    buf_ch(b, '"');
    buf_hex(b, v);
    buf_ch(b, '"');
}

static void buf_json_str(Buf *b, const uint8_t *s, size_t n)
{
    static const char hx[] = "0123456789abcdef";
    buf_reserve(b, n * 6 + 2);
    if (b->failed)
        return;
    b->data[b->len++] = '"';
    for (size_t i = 0; i < n; ++i) {
        uint8_t c = s[i];
        if (c == 34 || c == 92) {
            b->data[b->len++] = '\\';
            b->data[b->len++] = c;
        } else if (c == 8) {
            b->data[b->len++] = '\\';
            b->data[b->len++] = 'b';
        } else if (c == 12) {
            b->data[b->len++] = '\\';
            b->data[b->len++] = 'f';
        } else if (c == 10) {
            b->data[b->len++] = '\\';
            b->data[b->len++] = 'n';
        } else if (c == 13) {
            b->data[b->len++] = '\\';
            b->data[b->len++] = 'r';
        } else if (c == 9) {
            b->data[b->len++] = '\\';
            b->data[b->len++] = 't';
        } else if (c < 32) {
            b->data[b->len++] = '\\';
            b->data[b->len++] = 'u';
            b->data[b->len++] = '0';
            b->data[b->len++] = '0';
            b->data[b->len++] = (uint8_t)hx[c >> 4];
            b->data[b->len++] = (uint8_t)hx[c & 15];
        } else {
            b->data[b->len++] = c;
        }
    }
    b->data[b->len++] = '"';
}

static void buf_json_cstr(Buf *b, const char *s, size_t n)
{
    buf_json_str(b, (const uint8_t *)s, n);
}

static void buf_key(Buf *b, const char *key, int *first)
{
    if (!*first)
        buf_ch(b, ',');
    *first = 0;
    buf_ch(b, '"');
    buf_lit(b, key);
    buf_lit(b, "\":");
}

static void buf_str_field(Buf *b, const char *key, const uint8_t *s, size_t n, int *first)
{
    buf_key(b, key, first);
    buf_json_str(b, s, n);
}

static void buf_hex_field(Buf *b, const char *key, uint64_t v, int *first)
{
    buf_key(b, key, first);
    buf_hex_str(b, v);
}

static void buf_dec_field(Buf *b, const char *key, uint64_t v, int *first)
{
    buf_key(b, key, first);
    buf_dec(b, v);
}

static void buf_bool_field(Buf *b, const char *key, int v, int *first)
{
    buf_key(b, key, first);
    buf_lit(b, v ? "true" : "false");
}

/* ELF image and lazy indexes                                                */

typedef struct {
    uint32_t name_off;
    const uint8_t *name;
    size_t name_len;
    uint32_t type;
    uint64_t flags;
    uint64_t addr;
    uint64_t off;
    uint64_t size;
    uint32_t link;
    uint32_t info;
    uint64_t addralign;
    uint64_t entsize;
} RexSec;

typedef struct {
    uint32_t type;
    uint32_t flags;
    uint64_t off;
    uint64_t vaddr;
    uint64_t paddr;
    uint64_t filesz;
    uint64_t memsz;
    uint64_t align;
} RexPhdr;

typedef struct {
    uint64_t tag;
    uint64_t val;
    uint64_t file_off;
} RexDynEntry;

typedef struct {
    int loaded;
    RexDynEntry *entries;
    size_t count;
    size_t cap;
    const uint8_t *strtab;
    size_t strsz;
    uint64_t strtab_va;
    uint64_t symtab_va;
    uint64_t symtab_section;
    uint64_t syment;
    uint64_t rela_va, relasz, relaent;
    uint64_t rel_va, relsz, relent;
    uint64_t jmprel_va, pltrelsz, pltrel;
    uint64_t pltgot;
    uint64_t versym_va;
    uint64_t verneed_va, verneednum;
    uint64_t verdef_va, verdefnum;
    uint64_t init, fini;
    uint64_t init_array, init_arraysz;
    uint64_t fini_array, fini_arraysz;
    uint64_t preinit_array, preinit_arraysz;
    uint64_t flags, flags1;
    uint64_t soname_off, rpath_off, runpath_off;
    int has_soname, has_rpath, has_runpath;
    uint64_t *needed;
    size_t nneeded, needed_cap;
    int bind_now;
    int textrel;
    int static_pie;
} RexDyn;

typedef struct {
    uint64_t addr;
    uint64_t end;          /* 0 when unknown */
    const uint8_t *name;   /* points into mapped image or generated buffer */
    size_t name_len;
    uint16_t source;       /* bit flags */
    uint8_t binding;
    uint8_t sym_type;
    uint8_t is_synthetic;
} RexFunc;

typedef struct {
    char name[96];
} RexSyntheticName;

typedef struct {
    uint64_t start;
    uint64_t end;
    uint64_t fde_off;
    uint64_t lsda;
    uint32_t cie_off;
    uint8_t has_lsda;
    uint8_t cie_version;
    uint8_t fde_enc;
    uint8_t lsda_enc;
    uint8_t signal_frame;
    uint8_t has_augmentation;
    uint8_t aug_z;
    uint8_t aug_l;
    uint8_t aug_r;
    uint8_t aug_p;
    uint8_t aug_s;
    uint64_t code_align;
    int64_t data_align;
    uint64_t ra_reg;
    uint64_t personality;
} RexFde;

typedef struct {
    int loaded;
    int valid;
    uint64_t eh_off;
    uint64_t eh_addr;
    uint64_t eh_size;
    uint64_t hdr_off;
    uint64_t hdr_addr;
    uint64_t hdr_size;
    uint8_t hdr_version;
    uint8_t eh_ptr_enc;
    uint8_t fde_count_enc;
    uint8_t table_enc;
    uint64_t eh_frame_ptr;
    uint64_t count;
    uint64_t table_off;
    uint64_t table_entry_size;
    uint64_t *starts;
    uint64_t *fde_vas;
} RexEhHdr;

typedef struct {
    uint64_t addr;
    uint64_t order;
    const uint8_t *file;
    size_t file_len;
    const uint8_t *dir;
    size_t dir_len;
    uint32_t line;
    uint16_t column;
    uint8_t is_stmt;
    uint8_t end_sequence;
} RexLineRow;

typedef struct {
    const uint8_t *name;
    size_t name_len;
    uint64_t type_off;
    uint64_t offset_bits;
    int64_t const_value;
    uint8_t has_type;
    uint8_t has_offset;
    uint8_t has_const;
    uint8_t is_enumerator;
} RexDwarfMember;

typedef struct {
    uint64_t die_off;
    uint64_t type_off;
    uint64_t origin_off;
    uint64_t byte_size;
    uint64_t low_pc;
    uint64_t high_pc;
    uint64_t decl_file;
    uint64_t decl_line;
    uint64_t loc_addr;
    const uint8_t *name;
    size_t name_len;
    const uint8_t *loc;
    size_t loc_len;
    uint16_t tag;
    uint32_t cu;
    uint8_t has_name;
    uint8_t has_size;
    uint8_t has_type;
    uint8_t has_low_pc;
    uint8_t has_origin;
    uint8_t has_decl_file;
    uint8_t has_decl_line;
    uint8_t has_loc;
    uint8_t has_loc_addr;
    RexDwarfMember *members;
    size_t nmembers, capmembers;
} RexDwarfType;

typedef struct {
    uint64_t offset;
    uint64_t low_pc;
    uint64_t str_offsets_base;
    uint64_t addr_base;
    uint16_t version;
    uint8_t addr_size;
    uint8_t is_dwarf64;
    const uint8_t *name;
    size_t name_len;
    const uint8_t *comp_dir;
    size_t comp_dir_len;
    const uint8_t *producer;
    size_t producer_len;
    uint16_t language;
} RexDwarfUnit;

typedef struct {
    uint64_t stub;
    uint64_t got;
    const uint8_t *name;
    size_t name_len;
    uint64_t end;
} RexPlt;

typedef struct {
    uint64_t got;
    const uint8_t *name;
    size_t name_len;
} GotRel;

enum {
    FUNC_SRC_SYMBOL = 1,
    FUNC_SRC_EH_FRAME = 2,
    FUNC_SRC_ENTRY = 4,
    FUNC_SRC_INIT_ARRAY = 8,
    FUNC_SRC_PLT = 16,
    FUNC_SRC_CALL = 32,
    FUNC_SRC_ADDR = 64,
};

typedef struct {
    RexMapCache cache;
    int mapped;
    const uint8_t *map;
    uint64_t size;
    uint64_t identity_dev;
    uint64_t identity_ino;
    uint64_t identity_size;
    int64_t identity_mtime_sec;
    int64_t identity_mtime_nsec;
    int64_t identity_ctime_sec;
    int64_t identity_ctime_nsec;
    char path[4096];
    size_t path_len;

    uint16_t e_type;
    uint16_t e_machine;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
    uint32_t phnum;
    uint32_t shnum;
    uint32_t shstrndx;
    int ph_loaded;
    int ph_valid;
    int sec_loaded;
    int sec_valid;

    RexPhdr *phdrs;
    RexSec *secs;
    RexDyn dyn;
    RexFde *fdes;
    size_t nfdes, capfdes;
    int fdes_loaded;
    int fdes_valid;
    RexEhHdr eh_hdr;
    RexPlt *plts;
    size_t nplts, capplts;
    int plts_loaded;
    GotRel *gots;
    size_t ngots, capgots;
    int gots_loaded;
    RexLineRow *lines;
    size_t nlines, caplines;
    int lines_loaded;
    int lines_valid;
    RexDwarfType *dtypes;
    size_t ndtypes, capdtypes;
    RexDwarfUnit *dunits;
    size_t ndunits, capdunits;
    int dwarf_loaded;
    int dwarf_valid;
    uint8_t *function_bits;
    size_t function_bits_size;
    RexFunc *funcs;
    size_t nfuncs, capfuncs;
    int funcs_loaded;
    csh cfg_handle;
    cs_insn *cfg_insn;
    int cfg_ready;
} Analysis;

static Analysis G;

static void analysis_reset_indexes(void)
{
    free(G.phdrs);
    G.phdrs = NULL;
    free(G.secs);
    G.secs = NULL;
    free(G.dyn.entries);
    G.dyn.entries = NULL;
    free(G.dyn.needed);
    G.dyn.needed = NULL;
    memset(&G.dyn, 0, sizeof G.dyn);
    free(G.fdes);
    G.fdes = NULL;
    G.nfdes = 0;
    G.capfdes = 0;
    G.fdes_loaded = 0;
    G.fdes_valid = 0;
    free(G.eh_hdr.starts);
    free(G.eh_hdr.fde_vas);
    memset(&G.eh_hdr, 0, sizeof G.eh_hdr);
    free(G.plts);
    G.plts = NULL;
    G.nplts = 0;
    G.capplts = 0;
    G.plts_loaded = 0;
    free(G.gots);
    G.gots = NULL;
    G.ngots = 0;
    G.capgots = 0;
    G.gots_loaded = 0;
    free(G.lines);
    G.lines = NULL;
    G.nlines = 0;
    G.caplines = 0;
    G.lines_loaded = 0;
    G.lines_valid = 0;
    for (size_t i = 0; i < G.ndtypes; ++i)
        free(G.dtypes[i].members);
    free(G.dtypes);
    G.dtypes = NULL;
    G.ndtypes = 0;
    G.capdtypes = 0;
    free(G.dunits);
    G.dunits = NULL;
    G.ndunits = 0;
    G.capdunits = 0;
    G.dwarf_loaded = 0;
    G.dwarf_valid = 0;
    free(G.function_bits);
    G.function_bits = NULL;
    G.function_bits_size = 0;
    free(G.funcs);
    G.funcs = NULL;
    G.nfuncs = 0;
    G.capfuncs = 0;
    G.funcs_loaded = 0;
    G.ph_loaded = 0;
    G.ph_valid = 0;
    G.sec_loaded = 0;
    G.sec_valid = 0;
}

static void analysis_close(void)
{
    analysis_reset_indexes();
    rex_map_cache_release(&G.cache);
    G.mapped = 0;
    G.map = NULL;
    G.size = 0;
    G.path_len = 0;
}

static int map_detail_error(int detail)
{
    if (detail == REX_MAP_DETAIL_NOT_REGULAR)
        return AN_ERR_NOT_REGULAR;
    return AN_ERR_IO;
}

static int analysis_open_mode(const uint8_t *path, size_t path_len, int require_elf)
{
    if (!path || path_len == 0 || path_len >= sizeof G.path)
        return AN_ERR_ARGS;
    for (size_t i = 0; i < path_len; ++i) {
        if (path[i] == 0)
            return AN_ERR_ARGS;
    }
    uint64_t size = 0;
    const uint8_t *map = NULL;
    int detail = 0;
    if (rex_map_file_cached(&G.cache, path, path_len, UINT64_MAX, &size, &map, &detail) != 0) {
        analysis_reset_indexes();
        G.mapped = 0;
        G.map = NULL;
        G.size = 0;
        G.path_len = 0;
        return map_detail_error(detail);
    }
    const RexMapCache *c = &G.cache;
    int same = G.path_len == path_len
        && G.identity_size == size
        && memcmp(G.path, path, path_len) == 0
        && G.identity_dev == (uint64_t)c->dev
        && G.identity_ino == (uint64_t)c->ino
        && G.identity_mtime_sec == c->mtime_sec
        && G.identity_mtime_nsec == c->mtime_nsec
        && G.identity_ctime_sec == c->ctime_sec
        && G.identity_ctime_nsec == c->ctime_nsec;
    int need_parse = !same || (require_elf && !G.mapped);
    if (!same) {
        analysis_reset_indexes();
        memcpy(G.path, path, path_len);
        G.path_len = path_len;
        G.identity_dev = (uint64_t)c->dev;
        G.identity_ino = (uint64_t)c->ino;
        G.identity_size = size;
        G.identity_mtime_sec = c->mtime_sec;
        G.identity_mtime_nsec = c->mtime_nsec;
        G.identity_ctime_sec = c->ctime_sec;
        G.identity_ctime_nsec = c->ctime_nsec;
        G.mapped = 0;
    }
    G.map = map;
    G.size = size;
    if (need_parse) {
        if (require_elf) {
            int header = rex_validate_elf_header(map, size);
            if (header < 0) {
                analysis_reset_indexes();
                G.mapped = 0;
                return header == -4 ? AN_ERR_TRUNCATED :
                       header == -5 ? AN_ERR_NOT_ELF :
                       header == -6 ? AN_ERR_UNSUPPORTED :
                       header == -7 ? AN_ERR_HEADER : AN_ERR_UNSUPPORTED;
            }
            const uint8_t *h = map;
            G.e_type = rex_rd16(h + 16);
            G.e_machine = rex_rd16(h + 18);
            G.e_entry = rex_rd64(h + 24);
            G.e_phoff = rex_rd64(h + 32);
            G.e_shoff = rex_rd64(h + 40);
            G.e_phentsize = rex_rd16(h + 54);
            G.e_phnum = rex_rd16(h + 56);
            G.e_shentsize = rex_rd16(h + 58);
            G.e_shnum = rex_rd16(h + 60);
            G.e_shstrndx = rex_rd16(h + 62);
            G.phnum = G.e_phnum;
            G.shnum = G.e_shnum;
            G.shstrndx = G.e_shstrndx;
            G.mapped = 1;
        } else {
            G.mapped = 0;
        }
    }
    return AN_OK;
}

static int analysis_open(const uint8_t *path, size_t path_len)
{
    return analysis_open_mode(path, path_len, 1);
}

/* Resolve section names without requiring full section parsing. */
static void load_sections(void)
{
    if (G.sec_loaded)
        return;
    G.sec_loaded = 1;
    G.sec_valid = 0;
    if (G.e_shoff == 0)
        return;
    if (G.e_shentsize != 64 || G.e_shoff > G.size)
        return;
    uint64_t shnum = G.e_shnum;
    if (shnum == 0) {
        if (G.e_shoff + 64 > G.size)
            return;
        shnum = rex_rd64(G.map + G.e_shoff + 32);
    }
    if (shnum == 0 || shnum > 0x100000u || shnum * 64 > G.size - G.e_shoff)
        return;
    uint64_t shstrndx = G.e_shstrndx;
    if (shstrndx == 0xffff) {
        shstrndx = rex_rd32(G.map + G.e_shoff + 40);
    }
    if (shstrndx >= shnum)
        shstrndx = 0;
    const uint8_t *headers = G.map + G.e_shoff;
    const uint8_t *shstr = NULL;
    uint64_t shstr_len = 0;
    if (shstrndx != 0) {
        const uint8_t *ss = headers + shstrndx * 64;
        uint64_t so = rex_rd64(ss + 24);
        uint64_t sl = rex_rd64(ss + 32);
        if (rex_rd32(ss + 4) == 3 && so <= G.size && sl <= G.size - so) {
            shstr = G.map + so;
            shstr_len = sl;
        }
    }
    RexSec *secs = calloc((size_t)shnum, sizeof *secs);
    if (!secs)
        return;
    for (uint64_t i = 0; i < shnum; ++i) {
        const uint8_t *sh = headers + i * 64;
        RexSec *s = &secs[i];
        s->name_off = rex_rd32(sh);
        s->type = rex_rd32(sh + 4);
        s->flags = rex_rd64(sh + 8);
        s->addr = rex_rd64(sh + 16);
        s->off = rex_rd64(sh + 24);
        s->size = rex_rd64(sh + 32);
        s->link = rex_rd32(sh + 40);
        s->info = rex_rd32(sh + 44);
        s->addralign = rex_rd64(sh + 48);
        s->entsize = rex_rd64(sh + 56);
        s->name = (const uint8_t *)"";
        s->name_len = 0;
        if (shstr && s->name_off < shstr_len) {
            const uint8_t *p = shstr + s->name_off;
            uint64_t rest = shstr_len - s->name_off;
            const uint8_t *nul = memchr(p, 0, (size_t)rest);
            size_t n = nul ? (size_t)(nul - p) : (size_t)rest;
            s->name = p;
            s->name_len = n;
        }
    }
    G.secs = secs;
    G.shnum = (uint32_t)shnum;
    G.shstrndx = (uint32_t)shstrndx;
    G.sec_valid = 1;
}

static int sec_name_eq(const RexSec *s, const char *name)
{
    size_t n = strlen(name);
    return s->name_len == n && memcmp(s->name, name, n) == 0;
}

static const RexSec *find_section_name(const char *name)
{
    load_sections();
    if (!G.secs)
        return NULL;
    for (size_t i = 0; i < G.shnum; ++i) {
        if (sec_name_eq(&G.secs[i], name))
            return &G.secs[i];
    }
    return NULL;
}

static const RexSec *find_section_type(uint32_t type, size_t skip)
{
    load_sections();
    if (!G.secs)
        return NULL;
    for (size_t i = 0; i < G.shnum; ++i) {
        if (G.secs[i].type == type) {
            if (skip == 0)
                return &G.secs[i];
            skip--;
        }
    }
    return NULL;
}

static const RexSec *section_by_index(uint32_t idx)
{
    load_sections();
    if (!G.sec_valid || idx >= G.shnum)
        return NULL;
    return &G.secs[idx];
}

static void load_phdrs(void)
{
    if (G.ph_loaded)
        return;
    G.ph_loaded = 1;
    G.ph_valid = 0;
    if (G.e_phnum == 0) {
        G.ph_valid = 1;
        return;
    }
    uint64_t phnum = G.e_phnum;
    if (phnum == 0xffff) {
        load_sections();
        if (G.sec_valid && G.shnum > 0)
            phnum = rex_rd32(G.map + G.e_shoff + 44);
        else
            return;
    }
    if (G.e_phentsize != 56 || G.e_phoff < 64 || G.e_phoff > G.size
        || phnum > 0x100000u || phnum * 56 > G.size - G.e_phoff)
        return;
    RexPhdr *ph = calloc((size_t)phnum, sizeof *ph);
    if (!ph)
        return;
    for (uint64_t i = 0; i < phnum; ++i) {
        const uint8_t *p = G.map + G.e_phoff + i * 56;
        ph[i].type = rex_rd32(p);
        ph[i].flags = rex_rd32(p + 4);
        ph[i].off = rex_rd64(p + 8);
        ph[i].vaddr = rex_rd64(p + 16);
        ph[i].paddr = rex_rd64(p + 24);
        ph[i].filesz = rex_rd64(p + 32);
        ph[i].memsz = rex_rd64(p + 40);
        ph[i].align = rex_rd64(p + 48);
    }
    G.phdrs = ph;
    G.phnum = (uint32_t)phnum;
    G.ph_valid = 1;
}

/* Map a virtual address to an unambiguous file-backed range. */
static int va_to_file(uint64_t va, uint64_t *off_out, uint64_t *avail_out)
{
    load_phdrs();
    if (G.ph_valid) {
        int found = 0;
        uint64_t off = 0, span = 0;
        for (uint32_t i = 0; i < G.phnum; ++i) {
            const RexPhdr *p = &G.phdrs[i];
            if (p->type != 1 || p->filesz == 0)
                continue;
            if (p->filesz > p->memsz || p->memsz > UINT64_MAX - p->vaddr)
                continue;
            if (p->off > G.size || p->filesz > G.size - p->off)
                continue;
            if (va < p->vaddr || va - p->vaddr >= p->filesz)
                continue;
            uint64_t rel = va - p->vaddr;
            uint64_t o = p->off + rel;
            uint64_t avail = p->filesz - rel;
            if (!found) {
                found = 1;
                off = o;
                span = avail;
            } else if (off != o) {
                /* conflicting overlap */
                return 0;
            } else if (avail < span) {
                span = avail;
            }
        }
        if (found) {
            if (off_out)
                *off_out = off;
            if (avail_out)
                *avail_out = span;
            return 1;
        }
    }
    /* Fallback for images without usable program headers: allocated sections. */
    load_sections();
    if (!G.secs)
        return 0;
    for (size_t i = 0; i < G.shnum; ++i) {
        const RexSec *s = &G.secs[i];
        if (!(s->flags & 2) || s->type == 8 || s->type == 0)
            continue;
        if (s->off > G.size || s->size > G.size - s->off)
            continue;
        if (va < s->addr || va - s->addr >= s->size)
            continue;
        uint64_t rel = va - s->addr;
        if (off_out)
            *off_out = s->off + rel;
        if (avail_out)
            *avail_out = s->size - rel;
        return 1;
    }
    return 0;
}

static int off_to_va(uint64_t off, uint64_t *va_out)
{
    load_phdrs();
    if (G.ph_valid) {
        for (uint32_t i = 0; i < G.phnum; ++i) {
            const RexPhdr *p = &G.phdrs[i];
            if (p->type != 1 || p->filesz == 0)
                continue;
            if (p->off <= off && off - p->off < p->filesz) {
                *va_out = p->vaddr + (off - p->off);
                return 1;
            }
        }
    }
    load_sections();
    if (G.secs) {
        for (size_t i = 0; i < G.shnum; ++i) {
            const RexSec *s = &G.secs[i];
            if (!(s->flags & 2) || s->type == 8)
                continue;
            if (s->off <= off && off - s->off < s->size) {
                *va_out = s->addr + (off - s->off);
                return 1;
            }
        }
    }
    return 0;
}

static int read_u64_va(uint64_t va, uint64_t *out)
{
    uint64_t off = 0, avail = 0;
    if (!va_to_file(va, &off, &avail) || avail < 8)
        return 0;
    *out = rex_rd64(G.map + off);
    return 1;
}

static void str_at(const uint8_t *base, size_t len, uint64_t off,
                   const uint8_t **s, size_t *n)
{
    *s = (const uint8_t *)"";
    *n = 0;
    if (!base || off >= len)
        return;
    const uint8_t *p = base + off;
    size_t rest = len - (size_t)off;
    const uint8_t *nul = memchr(p, 0, rest);
    size_t l = nul ? (size_t)(nul - p) : rest;
    *s = p;
    *n = l;
}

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
        if (!pd || pd->filesz < 16 || pd->off > G.size || pd->filesz > G.size - pd->off)
            return;
        off = pd->off;
        size = pd->filesz;
    }
    if (off > G.size || size > G.size - off)
        return;
    uint64_t count = size / 16;
    if (count == 0)
        return;
    RexDynEntry *entries = calloc((size_t)count, sizeof *entries);
    if (!entries)
        return;
    const uint8_t *base = G.map + off;
    size_t n = 0;
    for (uint64_t i = 0; i < count; ++i) {
        uint64_t tag = rex_rd64(base + i * 16);
        uint64_t val = rex_rd64(base + i * 16 + 8);
        if (tag == 0) {
            entries[n++] = (RexDynEntry){ tag, val, off + i * 16 };
            break;
        }
        entries[n++] = (RexDynEntry){ tag, val, off + i * 16 };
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
    const uint8_t *p = tab + idx * 24;
    out->name_off = rex_rd32(p);
    out->info = p[4];
    out->other = p[5];
    out->shndx = rex_rd16(p + 6);
    out->value = rex_rd64(p + 8);
    out->size = rex_rd64(p + 16);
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
    if (!symsec || (symsec->type != 2 && symsec->type != 11) || symsec->entsize != 24)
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
    if (nsyms_out) *nsyms_out = symsec->size / 24;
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
                                buf_hex_field(out, "symbol_value", sym.value, &f);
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
            uint32_t name = rex_rd32(p + 12);
            uint32_t next = rex_rd32(p + 16);
            if (ndx == ver) {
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
    buf_json_cstr(out, "ELF64", 5);
    buf_key(out, "arch", &f);
    buf_json_cstr(out, "x86_64", 6);
    buf_key(out, "type", &f);
    buf_json_cstr(out, G.e_type == 2 ? "ET_EXEC" : G.e_type == 3 ? "ET_DYN" : "ET_OTHER",
                  strlen(G.e_type == 2 ? "ET_EXEC" : G.e_type == 3 ? "ET_DYN" : "ET_OTHER"));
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
    buf_key(out, "format", &f); buf_json_cstr(out, "ELF64", 5);
    buf_key(out, "arch", &f); buf_json_cstr(out, "x86_64", 6);
    const char *typ = G.e_type == 2 ? "ET_EXEC" : G.e_type == 3 ? "ET_DYN" : "ET_OTHER";
    buf_key(out, "elf_type", &f); buf_json_cstr(out, typ, strlen(typ));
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
    buf_bool_field(out, "eh_frame", has_eh, &f);
    buf_bool_field(out, "build_id", has_build_id, &f);

    /* Canary / fortified imports from dynsym/symtab. */
    int canary = 0, fortify = 0;
    const RexSec *dynsym = find_section_type(11, 0);
    const RexSec *dynstrsec = section_by_index(dynsym ? dynsym->link : 0);
    if (dynsym && dynstrsec && dynsym->entsize == 24
        && dynsym->off <= G.size && dynsym->size <= G.size - dynsym->off
        && dynstrsec->off <= G.size && dynstrsec->size <= G.size - dynstrsec->off) {
        uint64_t n = dynsym->size / 24;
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

/* .eh_frame / .eh_frame_hdr and function discovery                         */

typedef struct {
    const uint8_t *base;
    const uint8_t *end;
    uint64_t base_off;
    uint64_t base_va;
    uint64_t datarel;
} EhCtx;

static int read_uleb(const uint8_t **pp, const uint8_t *end, uint64_t *out)
{
    const uint8_t *p = *pp;
    uint64_t v = 0;
    unsigned shift = 0;
    while (p < end && shift < 64) {
        uint8_t b = *p++;
        v |= (uint64_t)(b & 0x7f) << shift;
        if (!(b & 0x80)) {
            *pp = p;
            *out = v;
            return 1;
        }
        shift += 7;
    }
    return 0;
}

static int read_sleb(const uint8_t **pp, const uint8_t *end, int64_t *out)
{
    const uint8_t *p = *pp;
    uint64_t v = 0;
    unsigned shift = 0;
    uint8_t b = 0;
    while (p < end && shift < 64) {
        b = *p++;
        v |= (uint64_t)(b & 0x7f) << shift;
        shift += 7;
        if (!(b & 0x80)) {
            if (shift < 64 && (b & 0x40))
                v |= (~0ull) << shift;
            *pp = p;
            *out = (int64_t)v;
            return 1;
        }
    }
    return 0;
}

/* Read a DW_EH_PE_* encoded value. `pp` points into ctx->base. */
static int read_encoded(const EhCtx *ctx, const uint8_t **pp, uint8_t enc, uint64_t *out)
{
    if (out) *out = 0;
    if (enc == 0xff)
        return 0;
    const uint8_t *p = *pp;
    uint64_t field_off = ctx->base_off + (uint64_t)(p - ctx->base);
    uint64_t field_va = ctx->base_va + (uint64_t)(p - ctx->base);
    uint8_t fmt = enc & 0x0f;
    uint8_t app = enc & 0x70;
    uint64_t v = 0;
    int is_signed = 0;
    switch (fmt) {
    case 0x00: /* absptr */
        if (p + 8 > ctx->end) return 0;
        v = rex_rd64(p);
        p += 8;
        break;
    case 0x01: /* uleb128 */
        if (!read_uleb(&p, ctx->end, &v)) return 0;
        break;
    case 0x02: /* udata2 */
        if (p + 2 > ctx->end) return 0;
        v = rex_rd16(p); p += 2; break;
    case 0x03: /* udata4 */
        if (p + 4 > ctx->end) return 0;
        v = rex_rd32(p); p += 4; break;
    case 0x04: /* udata8 */
        if (p + 8 > ctx->end) return 0;
        v = rex_rd64(p); p += 8; break;
    case 0x09: { /* sleb128 */
        int64_t sv = 0;
        if (!read_sleb(&p, ctx->end, &sv)) return 0;
        v = (uint64_t)sv;
        is_signed = 1;
        break;
    }
    case 0x0a: /* sdata2 */
        if (p + 2 > ctx->end) return 0;
        v = (uint64_t)(int64_t)(int16_t)rex_rd16(p); p += 2; is_signed = 1; break;
    case 0x0b: /* sdata4 */
        if (p + 4 > ctx->end) return 0;
        v = (uint64_t)(int64_t)(int32_t)rex_rd32(p); p += 4; is_signed = 1; break;
    case 0x0c: /* sdata8 */
        if (p + 8 > ctx->end) return 0;
        v = rex_rd64(p); p += 8; is_signed = 1; break;
    default:
        return 0;
    }
    (void)is_signed;
    switch (app) {
    case 0x00: break;
    case 0x10: v += field_va; break;       /* pcrel */
    case 0x20: break;                       /* textrel: best effort absolute */
    case 0x30: v += ctx->datarel; break;    /* datarel */
    case 0x40: v += ctx->base_va; break;    /* funcrel */
    default: return 0;
    }
    if (enc & 0x80) {
        uint64_t off = 0, avail = 0;
        if (!va_to_file(v, &off, &avail) || avail < 8)
            return 0;
        v = rex_rd64(G.map + off);
    }
    *pp = p;
    if (out) *out = v;
    (void)field_off;
    return 1;
}

static int parse_cie(const EhCtx *ctx, uint64_t cie_off, RexFde *out)
{
    if (cie_off < ctx->base_off || cie_off >= ctx->base_off + (uint64_t)(ctx->end - ctx->base))
        return 0;
    const uint8_t *p = ctx->base + (cie_off - ctx->base_off);
    const uint8_t *end = ctx->end;
    if (p + 4 > end)
        return 0;
    uint64_t len = rex_rd32(p);
    p += 4;
    if (len == 0xffffffffu) {
        if (p + 8 > end) return 0;
        len = rex_rd64(p);
        p += 8;
    }
    if (len == 0 || len > (uint64_t)(end - p))
        return 0;
    const uint8_t *content_end = p + len;
    if (p + 4 > content_end)
        return 0;
    uint32_t cie_id = rex_rd32(p);
    p += 4;
    if (cie_id != 0)
        return 0;
    if (p >= content_end)
        return 0;
    RexFde cie;
    memset(&cie, 0, sizeof cie);
    cie.fde_off = cie_off;
    cie.cie_off = (uint32_t)cie_off;
    cie.cie_version = *p++;
    const uint8_t *aug = p;
    while (p < content_end && *p) p++;
    if (p >= content_end)
        return 0;
    size_t aug_len = (size_t)(p - aug);
    p++;
    if (!read_uleb(&p, content_end, &cie.code_align))
        return 0;
    if (!read_sleb(&p, content_end, &cie.data_align))
        return 0;
    if (cie.cie_version == 1) {
        if (p >= content_end) return 0;
        cie.ra_reg = *p++;
    } else {
        if (!read_uleb(&p, content_end, &cie.ra_reg))
            return 0;
    }
    if (aug_len > 0 && aug[0] == 'z') {
        cie.has_augmentation = 1;
        cie.aug_z = 1;
        uint64_t alen = 0;
        if (!read_uleb(&p, content_end, &alen))
            return 0;
        if (alen > (uint64_t)(content_end - p))
            return 0;
        const uint8_t *aug_end = p + alen;
        for (size_t i = 1; i < aug_len; ++i) {
            char c = (char)aug[i];
            if (c == 'R') {
                if (p >= aug_end) return 0;
                cie.fde_enc = *p++;
                cie.aug_r = 1;
            } else if (c == 'L') {
                if (p >= aug_end) return 0;
                cie.lsda_enc = *p++;
                cie.aug_l = 1;
            } else if (c == 'P') {
                if (p >= aug_end) return 0;
                uint8_t enc = *p++;
                uint64_t pv = 0;
                if (!read_encoded(ctx, &p, enc, &pv))
                    return 0;
                cie.personality = pv;
                cie.aug_p = 1;
            } else if (c == 'S') {
                cie.signal_frame = 1;
                cie.aug_s = 1;
            } else if (c == 'B') {
                /* AArch64 B-key; no inline data. */
            } else {
                /* Unknown augmentation: jump to declared end. */
                p = aug_end;
                break;
            }
        }
        p = aug_end;
    }
    *out = cie;
    return 1;
}

static int parse_fde(const EhCtx *ctx, uint64_t fde_off, RexFde *out)
{
    if (fde_off < ctx->base_off || fde_off >= ctx->base_off + (uint64_t)(ctx->end - ctx->base))
        return 0;
    const uint8_t *p = ctx->base + (fde_off - ctx->base_off);
    const uint8_t *end = ctx->end;
    if (p + 4 > end)
        return 0;
    uint64_t len = rex_rd32(p);
    uint64_t header_len = 4;
    p += 4;
    if (len == 0xffffffffu) {
        if (p + 8 > end) return 0;
        len = rex_rd64(p);
        p += 8;
        header_len += 8;
    }
    if (len == 0 || len > (uint64_t)(end - p))
        return 0;
    const uint8_t *content_end = p + len;
    if (p + 4 > content_end)
        return 0;
    uint64_t cie_ptr_field = fde_off + header_len;
    uint32_t cie_ptr = rex_rd32(p);
    p += 4;
    if (cie_ptr == 0)
        return 0; /* CIE, not FDE */
    uint64_t cie_off = cie_ptr_field - cie_ptr;
    RexFde cie;
    if (!parse_cie(ctx, cie_off, &cie))
        return 0;
    uint64_t start = 0, range = 0;
    if (!read_encoded(ctx, &p, cie.fde_enc, &start))
        return 0;
    if (!read_encoded(ctx, &p, cie.fde_enc & 0x0f, &range))
        return 0;
    uint64_t lsda = 0;
    int has_lsda = 0;
    if (cie.aug_z) {
        uint64_t alen = 0;
        if (!read_uleb(&p, content_end, &alen))
            return 0;
        if (alen > (uint64_t)(content_end - p))
            return 0;
        const uint8_t *aug_end = p + alen;
        if (cie.aug_l) {
            if (!read_encoded(ctx, &p, cie.lsda_enc, &lsda))
                return 0;
            has_lsda = lsda != 0;
        }
        p = aug_end;
    }
    (void)p;
    RexFde f = cie;
    f.start = start;
    f.end = (range > UINT64_MAX - start) ? UINT64_MAX : start + range;
    f.fde_off = fde_off;
    f.lsda = lsda;
    f.has_lsda = (uint8_t)has_lsda;
    f.start = start;
    *out = f;
    return 1;
}

static int ensure_eh_layout(void)
{
    if (G.eh_hdr.loaded)
        return G.eh_hdr.valid;
    G.eh_hdr.loaded = 1;
    G.eh_hdr.valid = 0;
    const RexSec *ehs = find_section_name(".eh_frame");
    if (ehs && ehs->off <= G.size && ehs->size <= G.size - ehs->off) {
        G.eh_hdr.eh_off = ehs->off;
        G.eh_hdr.eh_addr = ehs->addr;
        G.eh_hdr.eh_size = ehs->size;
    }
    const RexSec *hs = find_section_name(".eh_frame_hdr");
    if (hs && hs->off <= G.size && hs->size <= G.size - hs->off) {
        G.eh_hdr.hdr_off = hs->off;
        G.eh_hdr.hdr_addr = hs->addr;
        G.eh_hdr.hdr_size = hs->size;
    } else {
        load_phdrs();
        if (G.ph_valid) {
            for (uint32_t i = 0; i < G.phnum; ++i) {
                const RexPhdr *p = &G.phdrs[i];
                if (p->type == 0x6474e550u && p->filesz >= 4 && p->off <= G.size
                    && p->filesz <= G.size - p->off) {
                    G.eh_hdr.hdr_off = p->off;
                    G.eh_hdr.hdr_addr = p->vaddr;
                    G.eh_hdr.hdr_size = p->filesz;
                    break;
                }
            }
        }
    }
    if (G.eh_hdr.hdr_size >= 4) {
        EhCtx ctx = {
            .base = G.map + G.eh_hdr.hdr_off,
            .end = G.map + G.eh_hdr.hdr_off + G.eh_hdr.hdr_size,
            .base_off = G.eh_hdr.hdr_off,
            .base_va = G.eh_hdr.hdr_addr,
            .datarel = G.eh_hdr.hdr_addr,
        };
        const uint8_t *p = ctx.base;
        G.eh_hdr.hdr_version = *p++;
        G.eh_hdr.eh_ptr_enc = *p++;
        G.eh_hdr.fde_count_enc = *p++;
        G.eh_hdr.table_enc = *p++;
        uint64_t eh_ptr = 0, count = 0;
        if (G.eh_hdr.hdr_version == 1
            && read_encoded(&ctx, &p, G.eh_hdr.eh_ptr_enc, &eh_ptr)
            && read_encoded(&ctx, &p, G.eh_hdr.fde_count_enc, &count)) {
            G.eh_hdr.eh_frame_ptr = eh_ptr;
            G.eh_hdr.count = count;
            G.eh_hdr.table_off = (uint64_t)(p - G.map);
            uint8_t fmt = G.eh_hdr.table_enc & 0x0f;
            uint8_t fsz = fmt == 0 ? 8 : fmt == 2 || fmt == 0x0a ? 2 :
                          fmt == 3 || fmt == 0x0b ? 4 :
                          fmt == 4 || fmt == 0x0c ? 8 : 0;
            if (fsz && !(G.eh_hdr.table_enc & 0x80)) {
                G.eh_hdr.table_entry_size = (uint64_t)fsz * 2;
                uint64_t need = count * G.eh_hdr.table_entry_size;
                if (!(count > UINT64_MAX / G.eh_hdr.table_entry_size)
                    && (uint64_t)(ctx.end - p) >= need)
                    G.eh_hdr.valid = 1;
                else
                    G.eh_hdr.table_entry_size = 0;
            } else if (fmt == 1 || fmt == 9) {
                /* Variable-width table: allocate decoded arrays. */
                if (count <= 5000000u) {
                    uint64_t *starts = count ? malloc((size_t)count * sizeof *starts) : NULL;
                    uint64_t *fvas = count ? malloc((size_t)count * sizeof *fvas) : NULL;
                    if (count == 0 || (starts && fvas)) {
                        int ok = 1;
                        for (uint64_t i = 0; i < count; ++i) {
                            uint64_t s = 0, fv = 0;
                            if (!read_encoded(&ctx, &p, G.eh_hdr.table_enc, &s)
                                || !read_encoded(&ctx, &p, G.eh_hdr.table_enc, &fv)) {
                                ok = 0;
                                break;
                            }
                            starts[i] = s;
                            fvas[i] = fv;
                        }
                        if (ok) {
                            G.eh_hdr.starts = starts;
                            G.eh_hdr.fde_vas = fvas;
                            G.eh_hdr.valid = 2;
                        } else {
                            free(starts);
                            free(fvas);
                        }
                    }
                }
            }
            if (!G.eh_hdr.eh_size && eh_ptr) {
                uint64_t eo = 0, avail = 0;
                if (va_to_file(eh_ptr, &eo, &avail) && avail > 0) {
                    G.eh_hdr.eh_off = eo;
                    G.eh_hdr.eh_addr = eh_ptr;
                    G.eh_hdr.eh_size = avail;
                }
            }
        }
    }
    if (!G.eh_hdr.eh_off) {
        /* If no .eh_frame section, try eh_frame_ptr from the header. */
        if (G.eh_hdr.valid && G.eh_hdr.eh_frame_ptr) {
            uint64_t eo = 0, avail = 0;
            if (va_to_file(G.eh_hdr.eh_frame_ptr, &eo, &avail)) {
                G.eh_hdr.eh_off = eo;
                G.eh_hdr.eh_addr = G.eh_hdr.eh_frame_ptr;
                G.eh_hdr.eh_size = avail;
            }
        }
    }
    return G.eh_hdr.valid || G.eh_hdr.eh_off != 0;
}

static EhCtx eh_ctx(void)
{
    EhCtx ctx = {
        .base = G.map + G.eh_hdr.eh_off,
        .end = G.map + G.eh_hdr.eh_off + G.eh_hdr.eh_size,
        .base_off = G.eh_hdr.eh_off,
        .base_va = G.eh_hdr.eh_addr,
        .datarel = G.eh_hdr.valid ? G.eh_hdr.hdr_addr : G.eh_hdr.eh_addr,
    };
    return ctx;
}

static int fde_compare(const void *a, const void *b)
{
    const RexFde *fa = a, *fb = b;
    if (fa->start < fb->start) return -1;
    if (fa->start > fb->start) return 1;
    return 0;
}

static void ensure_fdes_loaded(void)
{
    if (G.fdes_loaded)
        return;
    G.fdes_loaded = 1;
    G.fdes_valid = 0;
    ensure_eh_layout();
    if (!G.eh_hdr.eh_off || !G.eh_hdr.eh_size)
        return;
    EhCtx ctx = eh_ctx();
    const uint8_t *p = ctx.base;
    const uint8_t *end = ctx.end;
    uint64_t off = ctx.base_off;
    size_t cap = 0;
    while (p + 4 <= end) {
        uint64_t len = rex_rd32(p);
        uint64_t hdr = 4;
        p += 4;
        if (len == 0)
            break;
        if (len == 0xffffffffu) {
            if (p + 8 > end) break;
            len = rex_rd64(p);
            p += 8;
            hdr += 8;
        }
        if (len > (uint64_t)(end - p))
            break;
        const uint8_t *content_end = p + len;
        if (p + 4 > content_end)
            break;
        uint32_t cie_id = rex_rd32(p);
        if (cie_id != 0) {
            RexFde f;
            if (parse_fde(&ctx, off, &f)) {
                if (f.start != 0 && f.end > f.start) {
                    if (G.nfdes == G.capfdes) {
                        size_t ncap = G.capfdes ? G.capfdes * 2 : 256;
                        RexFde *next = realloc(G.fdes, ncap * sizeof *next);
                        if (!next) break;
                        G.fdes = next;
                        G.capfdes = ncap;
                    }
                    G.fdes[G.nfdes++] = f;
                }
            }
        }
        p = content_end;
        off = ctx.base_off + (uint64_t)(p - ctx.base);
    }
    if (G.nfdes)
        qsort(G.fdes, G.nfdes, sizeof *G.fdes, fde_compare);
    G.fdes_valid = G.nfdes > 0;
}

static int fde_lookup_binary(uint64_t va, uint64_t *start, uint64_t *end)
{
    size_t lo = 0, hi = G.nfdes;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (G.fdes[mid].start <= va)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo == 0)
        return 0;
    const RexFde *f = &G.fdes[lo - 1];
    if (va < f->start || va >= f->end)
        return 0;
    if (start) *start = f->start;
    if (end) *end = f->end;
    return 1;
}

typedef struct {
    EhCtx ctx;
    const uint8_t *table;
    uint64_t entry_size;
} EhHdrTable;

static int eh_hdr_table_init(EhHdrTable *t)
{
    ensure_eh_layout();
    if (G.eh_hdr.valid == 1 && G.eh_hdr.table_entry_size) {
        t->ctx = (EhCtx){
            .base = G.map + G.eh_hdr.hdr_off,
            .end = G.map + G.eh_hdr.hdr_off + G.eh_hdr.hdr_size,
            .base_off = G.eh_hdr.hdr_off,
            .base_va = G.eh_hdr.hdr_addr,
            .datarel = G.eh_hdr.hdr_addr,
        };
        t->table = G.map + G.eh_hdr.table_off;
        t->entry_size = G.eh_hdr.table_entry_size;
        return 1;
    }
    if (G.eh_hdr.valid == 2 && G.eh_hdr.count) {
        t->table = NULL;
        t->entry_size = 0;
        t->ctx = eh_ctx();
        return 1;
    }
    return 0;
}

static int eh_hdr_entry(EhHdrTable *t, uint64_t idx, uint64_t *start, uint64_t *fde)
{
    if (idx >= G.eh_hdr.count)
        return 0;
    if (t->entry_size) {
        const uint8_t *p = t->table + idx * t->entry_size;
        if (G.eh_hdr.table_enc == 0x3b && t->entry_size == 8) {
            int32_t s = (int32_t)rex_rd32(p);
            int32_t f = (int32_t)rex_rd32(p + 4);
            if (start) *start = G.eh_hdr.hdr_addr + (uint64_t)(int64_t)s;
            if (fde) *fde = G.eh_hdr.hdr_addr + (uint64_t)(int64_t)f;
            return 1;
        }
        if (!read_encoded(&t->ctx, &p, G.eh_hdr.table_enc, start))
            return 0;
        if (fde && !read_encoded(&t->ctx, &p, G.eh_hdr.table_enc, fde))
            return 0;
        return 1;
    }
    if (start) *start = G.eh_hdr.starts[idx];
    if (fde) *fde = G.eh_hdr.fde_vas[idx];
    return 1;
}

static int eh_hdr_start_at(EhHdrTable *t, uint64_t idx, uint64_t *start)
{
    if (idx >= G.eh_hdr.count)
        return 0;
    if (t->entry_size && G.eh_hdr.table_enc == 0x3b && t->entry_size == 8) {
        int32_t s = (int32_t)rex_rd32(t->table + idx * 8);
        *start = G.eh_hdr.hdr_addr + (uint64_t)(int64_t)s;
        return 1;
    }
    return eh_hdr_entry(t, idx, start, NULL);
}

static int eh_hdr_has_start(EhHdrTable *t, uint64_t addr)
{
    uint64_t lo = 0, hi = G.eh_hdr.count;
    while (lo < hi) {
        uint64_t mid = lo + (hi - lo) / 2;
        uint64_t s = 0;
        if (!eh_hdr_start_at(t, mid, &s))
            return 0;
        if (s < addr) lo = mid + 1;
        else if (s > addr) hi = mid;
        else return 1;
    }
    return 0;
}

static int eh_hdr_find_le(EhHdrTable *t, uint64_t va, uint64_t *lo_out)
{
    /* Returns 1 when lo_out is the index of the last start <= va. */
    uint64_t lo = 0, hi = G.eh_hdr.count;
    while (lo < hi) {
        uint64_t mid = lo + (hi - lo) / 2;
        uint64_t s = 0;
        if (!eh_hdr_start_at(t, mid, &s))
            return 0;
        if (s <= va)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo == 0)
        return 0;
    *lo_out = lo - 1;
    return 1;
}

static int eh_lookup(uint64_t va, uint64_t *start, uint64_t *end)
{
    if (G.fdes_loaded)
        return fde_lookup_binary(va, start, end);
    ensure_eh_layout();
    EhHdrTable t;
    if (eh_hdr_table_init(&t) && G.eh_hdr.count) {
        uint64_t idx = 0;
        if (eh_hdr_find_le(&t, va, &idx)) {
            uint64_t fv = 0;
            if (eh_hdr_entry(&t, idx, NULL, &fv)) {
                uint64_t off = 0, avail = 0;
                if (va_to_file(fv, &off, &avail)) {
                    EhCtx ctx = eh_ctx();
                    RexFde f;
                    if (parse_fde(&ctx, off, &f) && f.start <= va && va < f.end) {
                        if (start) *start = f.start;
                        if (end) *end = f.end;
                        return 1;
                    }
                }
            }
        }
    }
    ensure_fdes_loaded();
    return fde_lookup_binary(va, start, end);
}

/* Find the next FDE start strictly greater than start, cheaply when possible. */
static int eh_next_start(uint64_t start, uint64_t *next)
{
    if (G.fdes_loaded) {
        if (!G.nfdes)
            return 0;
        size_t lo = 0, hi = G.nfdes;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (G.fdes[mid].start <= start) lo = mid + 1; else hi = mid;
        }
        if (lo < G.nfdes) { *next = G.fdes[lo].start; return 1; }
        return 0;
    }
    ensure_eh_layout();
    EhHdrTable t;
    if (!eh_hdr_table_init(&t) || !G.eh_hdr.count)
        return 0;
    uint64_t lo = 0, hi = G.eh_hdr.count;
    while (lo < hi) {
        uint64_t mid = lo + (hi - lo) / 2;
        uint64_t s = 0;
        if (!eh_hdr_entry(&t, mid, &s, NULL))
            return 0;
        if (s <= start)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo >= G.eh_hdr.count)
        return 0;
    return eh_hdr_entry(&t, lo, next, NULL);
}

/* Capstone analysis decoder                                                 */

static int cfg_ensure_handle(void)
{
    if (G.cfg_ready)
        return 1;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &G.cfg_handle) != CS_ERR_OK)
        return 0;
    cs_option(G.cfg_handle, CS_OPT_DETAIL, CS_OPT_ON);
    G.cfg_insn = cs_malloc(G.cfg_handle);
    if (!G.cfg_insn) {
        cs_close(&G.cfg_handle);
        return 0;
    }
    G.cfg_ready = 1;
    return 1;
}

static void cfg_reset_handle(void)
{
    if (!G.cfg_ready)
        return;
    if (G.cfg_insn)
        cs_free(G.cfg_insn, 1);
    cs_close(&G.cfg_handle);
    G.cfg_insn = NULL;
    G.cfg_ready = 0;
}

/* PLT stubs resolved through relocation sections                            */

typedef struct {
    uint64_t got;
    const uint8_t *name;
    size_t name_len;
} PltRel;

static void plt_add(uint64_t stub, uint64_t got, const uint8_t *name, size_t name_len)
{
    if (G.nplts == G.capplts) {
        size_t ncap = G.capplts ? G.capplts * 2 : 64;
        RexPlt *next = realloc(G.plts, ncap * sizeof *next);
        if (!next)
            return;
        G.plts = next;
        G.capplts = ncap;
    }
    G.plts[G.nplts++] = (RexPlt){ stub, got, name, name_len, 0 };
}

static int plt_compare(const void *a, const void *b)
{
    const RexPlt *pa = a, *pb = b;
    if (pa->stub < pb->stub) return -1;
    if (pa->stub > pb->stub) return 1;
    return 0;
}

static int plt_rel_compare(const void *a, const void *b)
{
    const PltRel *ra = a, *rb = b;
    if (ra->got < rb->got) return -1;
    if (ra->got > rb->got) return 1;
    return 0;
}

static const PltRel *plt_rel_find(const PltRel *rels, size_t nrels, uint64_t got)
{
    size_t lo = 0, hi = nrels;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (rels[mid].got < got) lo = mid + 1; else hi = mid;
    }
    if (lo < nrels && rels[lo].got == got)
        return &rels[lo];
    return NULL;
}

static void load_plts(void)
{
    if (G.plts_loaded)
        return;
    G.plts_loaded = 1;
    PltRel *rels = NULL;
    size_t nrels = 0, caprels = 0;
    load_sections();
    if (G.sec_valid && G.secs) {
        for (size_t si = 0; si < G.shnum; ++si) {
            const RexSec *rs = &G.secs[si];
            if (rs->type != 4 && rs->type != 9)
                continue;
            int is_plt = 0;
            if (rs->name_len >= 4 && memcmp(rs->name, ".rel", 4) == 0) {
                for (size_t k = 0; k + 3 <= rs->name_len; ++k) {
                    if (memcmp(rs->name + k, "plt", 3) == 0) {
                        is_plt = 1;
                        break;
                    }
                }
            }
            if (!is_plt)
                continue;
            int rela = rs->type == 4;
            uint64_t esz = rela ? 24 : 16;
            if (rs->entsize != 0 && rs->entsize != esz)
                continue;
            if (rs->off > G.size || rs->size > G.size - rs->off || rs->size % esz)
                continue;
            const RexSec *symsec = NULL;
            const uint8_t *strtab = NULL;
            uint64_t strsz = 0, nsyms = 0;
            if (!symtab_for_reloc(rs, &symsec, &strtab, &strsz, &nsyms))
                continue;
            uint64_t n = rs->size / esz;
            for (uint64_t j = 0; j < n; ++j) {
                const uint8_t *p = G.map + rs->off + j * esz;
                uint64_t roff = rex_rd64(p);
                uint64_t info = rex_rd64(p + 8);
                uint32_t symidx = (uint32_t)(info >> 32);
                RexSym sym;
                if (!symbol_at(G.map + symsec->off, nsyms, symidx, &sym))
                    continue;
                const uint8_t *nm = NULL;
                size_t nl = 0;
                str_at(strtab, (size_t)strsz, sym.name_off, &nm, &nl);
                if (nl == 0)
                    continue;
                if (nrels == caprels) {
                    size_t nc = caprels ? caprels * 2 : 64;
                    PltRel *next = realloc(rels, nc * sizeof *next);
                    if (!next) break;
                    rels = next;
                    caprels = nc;
                }
                rels[nrels++] = (PltRel){ roff, nm, nl };
            }
        }
    }
    if (nrels == 0) {
        free(rels);
        return;
    }
    qsort(rels, nrels, sizeof *rels, plt_rel_compare);
    /* Standard PLT entries are either `jmp [rip+disp32]` (ff 25) or
       `endbr64; jmp [rip+disp32]` (f3 0f 1e fa ff 25). Scanning bytes avoids
       Capstone setup and is sufficient for both .plt and .plt.sec/.plt.got. */
    for (size_t si = 0; si < G.shnum; ++si) {
        const RexSec *s = &G.secs[si];
        if (!(s->flags & 4) || s->size < 6 || s->off > G.size || s->size > G.size - s->off)
            continue;
        if (!(s->name_len >= 4 && memcmp(s->name, ".plt", 4) == 0))
            continue;
        const uint8_t *p = G.map + s->off;
        size_t n = (size_t)s->size;
        for (size_t i = 0; i + 6 <= n; ) {
            size_t jmp = 0;
            if (i + 10 <= n && p[i] == 0xf3 && p[i + 1] == 0x0f && p[i + 2] == 0x1e
                && p[i + 3] == 0xfa && p[i + 4] == 0xff && p[i + 5] == 0x25)
                jmp = i + 4;
            else if (p[i] == 0xff && p[i + 1] == 0x25)
                jmp = i;
            if (!jmp) {
                i++;
                continue;
            }
            int32_t disp = (int32_t)rex_rd32(p + jmp + 2);
            uint64_t next_va = s->addr + jmp + 6;
            uint64_t got = next_va + (uint64_t)(int64_t)disp;
            const PltRel *rel = plt_rel_find(rels, nrels, got);
            if (rel) {
                uint64_t stub = (jmp == i) ? s->addr + i : s->addr + i;
                plt_add(stub, got, rel->name, rel->name_len);
                i = jmp + 6;
            } else {
                i++;
            }
        }
    }
    free(rels);
    if (G.nplts) {
        qsort(G.plts, G.nplts, sizeof *G.plts, plt_compare);
        size_t unique = 0;
        for (size_t i = 0; i < G.nplts; ) {
            size_t j = i + 1;
            while (j < G.nplts && G.plts[j].stub == G.plts[i].stub)
                j++;
            G.plts[unique++] = G.plts[i];
            i = j;
        }
        G.nplts = unique;
        for (size_t i = 0; i < G.nplts; ++i) {
            uint64_t end = G.plts[i].stub + 16;
            if (i + 1 < G.nplts && G.plts[i + 1].stub > G.plts[i].stub
                && G.plts[i + 1].stub - G.plts[i].stub <= 64)
                end = G.plts[i + 1].stub;
            G.plts[i].end = end;
        }
    }
}

static int got_rel_compare(const void *a, const void *b)
{
    const GotRel *ra = a, *rb = b;
    if (ra->got < rb->got) return -1;
    if (ra->got > rb->got) return 1;
    return 0;
}

static void load_gots(void)
{
    if (G.gots_loaded)
        return;
    G.gots_loaded = 1;
    load_sections();
    if (!G.sec_valid || !G.secs)
        return;
    for (size_t si = 0; si < G.shnum; ++si) {
        const RexSec *rs = &G.secs[si];
        if (rs->type != 4 && rs->type != 9)
            continue;
        int rela = rs->type == 4;
        uint64_t esz = rela ? 24 : 16;
        if (rs->entsize != 0 && rs->entsize != esz)
            continue;
        if (rs->off > G.size || rs->size > G.size - rs->off || rs->size % esz)
            continue;
        const RexSec *symsec = NULL;
        const uint8_t *strtab = NULL;
        uint64_t strsz = 0, nsyms = 0;
        if (!symtab_for_reloc(rs, &symsec, &strtab, &strsz, &nsyms))
            continue;
        uint64_t n = rs->size / esz;
        for (uint64_t j = 0; j < n; ++j) {
            const uint8_t *p = G.map + rs->off + j * esz;
            uint64_t roff = rex_rd64(p);
            uint64_t info = rex_rd64(p + 8);
            uint32_t symidx = (uint32_t)(info >> 32);
            RexSym sym;
            if (!symbol_at(G.map + symsec->off, nsyms, symidx, &sym))
                continue;
            const uint8_t *nm = NULL;
            size_t nl = 0;
            str_at(strtab, (size_t)strsz, sym.name_off, &nm, &nl);
            if (nl == 0)
                continue;
            if (G.ngots == G.capgots) {
                size_t nc = G.capgots ? G.capgots * 2 : 64;
                GotRel *next = realloc(G.gots, nc * sizeof *next);
                if (!next) break;
                G.gots = next;
                G.capgots = nc;
            }
            G.gots[G.ngots++] = (GotRel){ roff, nm, nl };
        }
    }
    if (G.ngots > 1)
        qsort(G.gots, G.ngots, sizeof *G.gots, got_rel_compare);
}

static const GotRel *got_lookup(uint64_t got)
{
    load_gots();
    size_t lo = 0, hi = G.ngots;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (G.gots[mid].got < got) lo = mid + 1; else hi = mid;
    }
    if (lo < G.ngots && G.gots[lo].got == got)
        return &G.gots[lo];
    return NULL;
}

/* Function table                                                            */

static int is_exec_va(uint64_t va)
{
    load_phdrs();
    if (G.ph_valid) {
        for (uint32_t i = 0; i < G.phnum; ++i) {
            const RexPhdr *p = &G.phdrs[i];
            if (p->type != 1 || !(p->flags & 1) || p->filesz == 0)
                continue;
            if (p->off > G.size || p->filesz > G.size - p->off)
                continue;
            if (va >= p->vaddr && va - p->vaddr < p->filesz)
                return 1;
        }
    }
    load_sections();
    if (G.secs) {
        for (size_t i = 0; i < G.shnum; ++i) {
            const RexSec *s = &G.secs[i];
            if (!(s->flags & 4) || s->type == 8)
                continue;
            if (s->off > G.size || s->size > G.size - s->off)
                continue;
            if (va >= s->addr && va - s->addr < s->size)
                return 1;
        }
    }
    return 0;
}

static void func_add(RexFunc **arr, size_t *n, size_t *cap,
                     uint64_t start, uint64_t end,
                     const uint8_t *name, size_t name_len,
                     uint16_t source, uint8_t binding, uint8_t sym_type)
{
    if (!start || !is_exec_va(start))
        return;
    if (*n == *cap) {
        size_t nc = *cap ? *cap * 2 : 512;
        RexFunc *next = realloc(*arr, nc * sizeof *next);
        if (!next)
            return;
        *arr = next;
        *cap = nc;
    }
    (*arr)[*n] = (RexFunc){
        .addr = start,
        .end = end > start ? end : 0,
        .name = name,
        .name_len = name ? name_len : 0,
        .source = source,
        .binding = binding,
        .sym_type = sym_type,
    };
    (*n)++;
}

static int func_compare(const void *a, const void *b)
{
    const RexFunc *fa = a, *fb = b;
    if (fa->addr < fb->addr) return -1;
    if (fa->addr > fb->addr) return 1;
    /* Prefer named and symbol-sourced entries when merging. */
    if ((fa->name_len > 0) != (fb->name_len > 0))
        return fa->name_len > 0 ? -1 : 1;
    if ((fa->source & FUNC_SRC_SYMBOL) != (fb->source & FUNC_SRC_SYMBOL))
        return (fa->source & FUNC_SRC_SYMBOL) ? -1 : 1;
    if (fa->binding != fb->binding)
        return fa->binding > fb->binding ? -1 : 1;
    return 0;
}

static void collect_symbol_functions(RexFunc **arr, size_t *n, size_t *cap)
{
    load_sections();
    if (!G.sec_valid || !G.secs)
        return;
    for (size_t si = 0; si < G.shnum; ++si) {
        const RexSec *ss = &G.secs[si];
        if (ss->type != 2 && ss->type != 11)
            continue;
        if (ss->entsize != 24 || ss->off > G.size || ss->size > G.size - ss->off)
            continue;
        const RexSec *strsec = section_by_index(ss->link);
        if (!strsec || strsec->type != 3 || strsec->off > G.size
            || strsec->size > G.size - strsec->off)
            continue;
        uint64_t count = ss->size / 24;
        const uint8_t *strtab = G.map + strsec->off;
        for (uint64_t i = 0; i < count; ++i) {
            RexSym sym;
            if (!symbol_at(G.map + ss->off, count, i, &sym))
                break;
            uint8_t ty = sym.info & 15;
            if (ty != 2 && ty != 10)
                continue;
            if (sym.shndx == 0 || sym.value == 0)
                continue;
            const uint8_t *nm = NULL;
            size_t nl = 0;
            str_at(strtab, (size_t)strsec->size, sym.name_off, &nm, &nl);
            if (nl == 0)
                continue;
            uint64_t end = sym.size > 0 && sym.size < UINT64_MAX - sym.value
                         ? sym.value + sym.size : 0;
            func_add(arr, n, cap, sym.value, end, nm, nl, FUNC_SRC_SYMBOL,
                     sym.info >> 4, ty);
        }
    }
}

static void collect_array_functions(RexFunc **arr, size_t *n, size_t *cap,
                                    uint64_t va, uint64_t bytes, uint16_t source)
{
    if (!va || !bytes)
        return;
    for (uint64_t off = 0; off + 8 <= bytes; off += 8) {
        uint64_t ptr = 0;
        if (!read_u64_va(va + off, &ptr))
            break;
        if (ptr && ptr != UINT64_MAX)
            func_add(arr, n, cap, ptr, 0, NULL, 0, source, 0, 0);
    }
}

static void merge_functions(RexFunc *arr, size_t n)
{
    if (!arr || n == 0)
        return;
    qsort(arr, n, sizeof *arr, func_compare);
    size_t out = 0;
    for (size_t i = 0; i < n; ++i) {
        RexFunc f = arr[i];
        if (out > 0 && arr[out - 1].addr == f.addr) {
            RexFunc *dst = &arr[out - 1];
            dst->source |= f.source;
            if (f.end > dst->end)
                dst->end = f.end;
            if (dst->name_len == 0 && f.name_len > 0) {
                dst->name = f.name;
                dst->name_len = f.name_len;
            }
            if (f.binding > dst->binding)
                dst->binding = f.binding;
            if (dst->sym_type == 0 && f.sym_type)
                dst->sym_type = f.sym_type;
            continue;
        }
        arr[out++] = f;
    }
    G.funcs = arr;
    G.nfuncs = out;
    G.capfuncs = n;
}

static void discover_call_functions_from_entry(RexFunc **arr, size_t *n, size_t *cap);

static void ensure_funcs_loaded(void)
{
    if (G.funcs_loaded)
        return;
    G.funcs_loaded = 1;
    RexFunc *arr = NULL;
    size_t n = 0, cap = 0;
    load_phdrs();
    load_dynamic();
    load_plts();

    collect_symbol_functions(&arr, &n, &cap);

    ensure_fdes_loaded();
    if (G.fdes_valid) {
        for (size_t i = 0; i < G.nfdes; ++i) {
            func_add(&arr, &n, &cap, G.fdes[i].start, G.fdes[i].end,
                     NULL, 0, FUNC_SRC_EH_FRAME, 0, 0);
        }
    }
    if (G.e_entry)
        func_add(&arr, &n, &cap, G.e_entry, 0, NULL, 0, FUNC_SRC_ENTRY, 0, 0);
    if (G.dyn.loaded) {
        collect_array_functions(&arr, &n, &cap, G.dyn.init_array,
                                G.dyn.init_arraysz, FUNC_SRC_INIT_ARRAY);
        collect_array_functions(&arr, &n, &cap, G.dyn.fini_array,
                                G.dyn.fini_arraysz, FUNC_SRC_INIT_ARRAY);
        collect_array_functions(&arr, &n, &cap, G.dyn.preinit_array,
                                G.dyn.preinit_arraysz, FUNC_SRC_INIT_ARRAY);
        if (G.dyn.init)
            func_add(&arr, &n, &cap, G.dyn.init, 0, NULL, 0, FUNC_SRC_INIT_ARRAY, 0, 0);
        if (G.dyn.fini)
            func_add(&arr, &n, &cap, G.dyn.fini, 0, NULL, 0, FUNC_SRC_INIT_ARRAY, 0, 0);
    } else {
        const RexSec *ia = find_section_name(".init_array");
        if (ia) collect_array_functions(&arr, &n, &cap, ia->addr, ia->size, FUNC_SRC_INIT_ARRAY);
        const RexSec *fa = find_section_name(".fini_array");
        if (fa) collect_array_functions(&arr, &n, &cap, fa->addr, fa->size, FUNC_SRC_INIT_ARRAY);
    }
    for (size_t i = 0; i < G.nplts; ++i) {
        func_add(&arr, &n, &cap, G.plts[i].stub, G.plts[i].end,
                 G.plts[i].name, G.plts[i].name_len, FUNC_SRC_PLT, 1, 2);
    }
    /* If there is no unwind/symbol coverage, recover direct call targets from
       the entry/init seeds. This keeps stripped, no-eh_frame binaries useful
       without paying full-binary discovery cost for normal binaries. */
    if (n > 0) {
        int has_func_seed = 0;
        for (size_t i = 0; i < n; ++i) {
            if (arr[i].source & (FUNC_SRC_SYMBOL | FUNC_SRC_EH_FRAME)) {
                has_func_seed = 1;
                break;
            }
        }
        if (!has_func_seed)
            discover_call_functions_from_entry(&arr, &n, &cap);
    }
    merge_functions(arr, n);
}

static int func_find_containing(uint64_t va, size_t *idx_out)
{
    ensure_funcs_loaded();
    if (!G.nfuncs)
        return 0;
    size_t lo = 0, hi = G.nfuncs;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (G.funcs[mid].addr <= va)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo == 0)
        return 0;
    size_t idx = lo - 1;
    const RexFunc *f = &G.funcs[idx];
    if (va < f->addr)
        return 0;
    if (f->end > f->addr) {
        if (va >= f->end)
            return 0;
    } else if (va != f->addr) {
        return 0;
    }
    if (idx_out) *idx_out = idx;
    return 1;
}

static int func_find_exact(uint64_t va, size_t *idx_out)
{
    ensure_funcs_loaded();
    if (!G.nfuncs)
        return 0;
    size_t lo = 0, hi = G.nfuncs;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (G.funcs[mid].addr < va)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo < G.nfuncs && G.funcs[lo].addr == va) {
        if (idx_out) *idx_out = lo;
        return 1;
    }
    return 0;
}

static const RexFunc *func_for_va(uint64_t va)
{
    size_t idx = 0;
    if (func_find_containing(va, &idx))
        return &G.funcs[idx];
    return NULL;
}

/* Fast single-symbol lookup for hot per-query paths. Scans the symbol table
   entries but only touches string bytes for exact value matches. */
static int symbol_name_for_va(uint64_t va, const uint8_t **name, size_t *len,
                              uint8_t *binding_out, uint8_t *type_out)
{
    load_sections();
    *name = NULL;
    *len = 0;
    if (binding_out) *binding_out = 0;
    if (type_out) *type_out = 0;
    if (!G.sec_valid || !G.secs)
        return 0;
    int found = 0;
    uint8_t best_binding = 0;
    for (size_t si = 0; si < G.shnum; ++si) {
        const RexSec *ss = &G.secs[si];
        if (ss->type != 2 && ss->type != 11)
            continue;
        if (ss->entsize != 24 || ss->off > G.size || ss->size > G.size - ss->off)
            continue;
        const RexSec *strsec = section_by_index(ss->link);
        if (!strsec || strsec->type != 3 || strsec->off > G.size
            || strsec->size > G.size - strsec->off)
            continue;
        uint64_t count = ss->size / 24;
        const uint8_t *tab = G.map + ss->off;
        for (uint64_t i = 0; i < count; ++i) {
            const uint8_t *p = tab + i * 24;
            if (rex_rd64(p + 8) != va)
                continue;
            uint8_t info = p[4];
            uint8_t ty = info & 15;
            if (ty != 2 && ty != 10)
                continue;
            if (rex_rd16(p + 6) == 0)
                continue;
            uint32_t name_off = rex_rd32(p);
            const uint8_t *nm = NULL;
            size_t nl = 0;
            str_at(G.map + strsec->off, (size_t)strsec->size, name_off, &nm, &nl);
            if (nl == 0)
                continue;
            uint8_t b = info >> 4;
            if (!found || b > best_binding) {
                *name = nm;
                *len = nl;
                best_binding = b;
                found = 1;
                if (binding_out) *binding_out = b;
                if (type_out) *type_out = ty;
                if (b == 1) /* STB_GLOBAL: alias priority is sufficient */
                    return 1;
            }
        }
    }
    return found;
}

static int va_in_plt_section(uint64_t va)
{
    load_sections();
    if (!G.sec_valid || !G.secs)
        return 0;
    for (size_t i = 0; i < G.shnum; ++i) {
        const RexSec *s = &G.secs[i];
        if (!(s->flags & 4) || s->name_len < 4)
            continue;
        if (memcmp(s->name, ".plt", 4) != 0)
            continue;
        if (va >= s->addr && va - s->addr < s->size)
            return 1;
    }
    return 0;
}

static int plt_name_for_va(uint64_t va, uint64_t *start_out, uint64_t *end_out,
                           const uint8_t **name, size_t *len)
{
    if (!va_in_plt_section(va))
        return 0;
    load_plts();
    for (size_t i = 0; i < G.nplts; ++i) {
        uint64_t st = G.plts[i].stub;
        uint64_t en = G.plts[i].end;
        if (va == st || (va >= st && en > st && va < en)) {
            if (start_out) *start_out = st;
            if (end_out) *end_out = en;
            if (name) *name = G.plts[i].name;
            if (len) *len = G.plts[i].name_len;
            return 1;
        }
    }
    return 0;
}

/* Resolve a VA to function metadata without building the whole function table. */
static int symbol_containing_va(uint64_t va, uint64_t *start, uint64_t *end,
                                const uint8_t **name, size_t *len,
                                uint8_t *binding_out, uint8_t *type_out)
{
    load_sections();
    if (!G.sec_valid || !G.secs)
        return 0;
    int found = 0;
    uint8_t best = 0;
    for (size_t si = 0; si < G.shnum; ++si) {
        const RexSec *ss = &G.secs[si];
        if (ss->type != 2 && ss->type != 11)
            continue;
        if (ss->entsize != 24 || ss->off > G.size || ss->size > G.size - ss->off)
            continue;
        const RexSec *strsec = section_by_index(ss->link);
        if (!strsec || strsec->type != 3 || strsec->off > G.size
            || strsec->size > G.size - strsec->off)
            continue;
        uint64_t count = ss->size / 24;
        const uint8_t *tab = G.map + ss->off;
        for (uint64_t i = 0; i < count; ++i) {
            const uint8_t *p = tab + i * 24;
            uint8_t info = p[4];
            uint8_t ty = info & 15;
            if (ty != 2 && ty != 10)
                continue;
            uint16_t shndx = rex_rd16(p + 6);
            if (shndx == 0)
                continue;
            uint64_t val = rex_rd64(p + 8);
            uint64_t sz = rex_rd64(p + 16);
            if (sz == 0 || va < val || va - val >= sz)
                continue;
            const uint8_t *nm = NULL;
            size_t nl = 0;
            str_at(G.map + strsec->off, (size_t)strsec->size, rex_rd32(p), &nm, &nl);
            uint8_t b = info >> 4;
            if (!found || b > best) {
                *start = val;
                *end = val + sz;
                *name = nm;
                *len = nl;
                best = b;
                if (binding_out) *binding_out = b;
                if (type_out) *type_out = ty;
                found = 1;
            }
        }
    }
    return found;
}

static int fast_resolve_func(uint64_t va, RexFunc *out, int allow_address_fallback)
{
    memset(out, 0, sizeof *out);
    uint64_t start = 0, end = 0;
    const uint8_t *nm = NULL;
    size_t nl = 0;
    uint8_t bind = 0, ty = 0;
    int have_symbol = 0, have_plt = 0, have_eh = 0;
    /* PLT stubs are more precise than overlapping FDE ranges (linkers may
       emit one FDE covering the whole .plt section). */
    if (plt_name_for_va(va, &start, &end, &nm, &nl)) {
        have_plt = 1;
        if (eh_lookup(va, NULL, NULL))
            have_eh = 1;
    } else {
        have_eh = eh_lookup(va, &start, &end);
        if (!have_eh) {
            if (symbol_name_for_va(va, &nm, &nl, &bind, &ty)) {
                start = va;
                have_symbol = 1;
            } else if (symbol_containing_va(va, &start, &end, &nm, &nl, &bind, &ty)) {
                have_symbol = 1;
            } else if (allow_address_fallback && is_exec_va(va)) {
                start = va;
            } else {
                return 0;
            }
        } else {
            if (symbol_name_for_va(start, &nm, &nl, &bind, &ty))
                have_symbol = 1;
        }
    }
    out->addr = start;
    out->end = end > start ? end : 0;
    out->name = nm;
    out->name_len = nl;
    out->binding = bind;
    out->sym_type = ty;
    uint16_t src = 0;
    if (have_eh) src |= FUNC_SRC_EH_FRAME;
    if (have_symbol) src |= FUNC_SRC_SYMBOL;
    if (have_plt) src |= FUNC_SRC_PLT;
    if (start == G.e_entry) src |= FUNC_SRC_ENTRY;
    if (!src) src = FUNC_SRC_ADDR;
    out->source = src;
    return 1;
}

/* Forward declarations for CFG used by optional discovery. */
typedef struct {
    uint64_t va;
    uint64_t file_off;
    uint8_t size;
    uint8_t bytes[15];
    char mnemonic[32];
    char operands[160];
} RInsn;

typedef struct {
    uint64_t start;
    uint64_t end;
    uint32_t first_insn;
    uint32_t insn_count;
    uint8_t succ_count;
    uint8_t unresolved_indirect;
    uint8_t cmp_valid;
    uint8_t cmp_reg;
    uint16_t cmp_bound;
    uint64_t succ_va[2];
    uint8_t succ_kind[2]; /* 1 fallthrough, 2 branch, 3 jump */
} RBlock;

typedef struct {
    uint64_t site;
    uint64_t target;
    const uint8_t *name;
    size_t name_len;
    uint8_t direct;
    uint8_t tail;
    uint8_t import;
} RCall;

typedef struct {
    uint64_t from;
    uint64_t site;
    uint64_t table_base;
    uint32_t count;
    uint8_t index_reg;
    uint32_t case_count;
    uint64_t *targets;
    uint64_t *case_targets;
} RJumpTable;

typedef struct {
    uint8_t kind; /* 0 none, 1 address/constant, 2 table load, 3 table load + base */
    uint8_t entry_size;
    uint8_t scale;
    uint8_t sign_extend;
    uint8_t index_reg;
    uint16_t bound;
    uint64_t addr;
    uint64_t add_base;
} JTReg;

typedef struct {
    RBlock *blocks;
    size_t nblocks, capblocks;
    RInsn *insns;
    size_t ninsns, capinsns;
    RCall *calls;
    size_t ncalls, capcalls;
    RJumpTable *jtables;
    size_t njtables, capjtables;
    uint64_t func_start;
    uint64_t func_end;
    uint64_t computed_end;
    uint64_t bytes_decoded;
    int stop;
    int has_indirect_call;
    int has_unresolved_jump;
    char stop_reason[32];
} CFG;

static void cfg_free(CFG *cfg)
{
    for (size_t i = 0; i < cfg->njtables; ++i) {
        free(cfg->jtables[i].targets);
        free(cfg->jtables[i].case_targets);
    }
    free(cfg->jtables);
    free(cfg->blocks);
    free(cfg->insns);
    free(cfg->calls);
    memset(cfg, 0, sizeof *cfg);
}

static int cfg_parse(uint64_t start, uint64_t end, CFG *cfg);

static void discover_call_functions_from_entry(RexFunc **arr, size_t *n, size_t *cap)
{
    uint64_t seed = G.e_entry;
    if (!seed) {
        for (size_t i = 0; i < *n; ++i) {
            if ((*arr)[i].source & FUNC_SRC_INIT_ARRAY) {
                seed = (*arr)[i].addr;
                break;
            }
        }
    }
    if (!seed || !is_exec_va(seed))
        return;
    enum { MAX_DISC = 2048 };
    uint64_t queue[MAX_DISC];
    size_t qn = 0, qi = 0;
    queue[qn++] = seed;
    for (size_t i = 0; i < *n && qn < MAX_DISC; ++i) {
        if ((*arr)[i].source & FUNC_SRC_INIT_ARRAY) {
            uint64_t a = (*arr)[i].addr;
            int seen = 0;
            for (size_t k = 0; k < qn; ++k) if (queue[k] == a) { seen = 1; break; }
            if (!seen) queue[qn++] = a;
        }
    }
    while (qi < qn) {
        uint64_t fn = queue[qi++];
        CFG cfg;
        if (cfg_parse(fn, 0, &cfg) == 0) {
            cfg_free(&cfg);
            continue;
        }
        for (size_t i = 0; i < cfg.ncalls; ++i) {
            if (!cfg.calls[i].direct || !cfg.calls[i].target)
                continue;
            uint64_t t = cfg.calls[i].target;
            if (!is_exec_va(t))
                continue;
            int known = 0;
            for (size_t k = 0; k < *n; ++k) {
                if ((*arr)[k].addr == t) {
                    if ((*arr)[k].source & FUNC_SRC_CALL) {
                        (*arr)[k].source &= (uint16_t)~FUNC_SRC_CALL;
                    }
                    known = 1;
                    break;
                }
            }
            if (!known) {
                size_t before = *n;
                func_add(arr, n, cap, t, 0, NULL, 0, FUNC_SRC_CALL, 0, 0);
                if (*n > before && qn < MAX_DISC)
                    queue[qn++] = t;
            }
        }
        cfg_free(&cfg);
    }
}

/* CFG builder                                                               */

typedef struct {
    uint64_t *items;
    size_t count, cap;
} WorkList;

static int wl_push(WorkList *w, uint64_t va)
{
    for (size_t i = 0; i < w->count; ++i)
        if (w->items[i] == va)
            return 1;
    if (w->count == w->cap) {
        size_t nc = w->cap ? w->cap * 2 : 64;
        if (nc > AN_MAX_CFG_BLOCKS + 1)
            nc = AN_MAX_CFG_BLOCKS + 1;
        uint64_t *next = realloc(w->items, nc * sizeof *next);
        if (!next)
            return 0;
        w->items = next;
        w->cap = nc;
    }
    w->items[w->count++] = va;
    return 1;
}

static int cfg_block_index(const CFG *cfg, uint64_t start)
{
    for (size_t i = 0; i < cfg->nblocks; ++i)
        if (cfg->blocks[i].start == start)
            return (int)i;
    return -1;
}

static void cfg_add_edge(CFG *cfg, RBlock *b, uint64_t target, uint8_t kind);

static int wl_contains(const WorkList *w, uint64_t va)
{
    for (size_t i = 0; i < w->count; ++i)
        if (w->items[i] == va)
            return 1;
    return 0;
}

/* Split a block when a discovered branch target lands on an instruction in
   its interior. The prefix falls through to the new suffix block. */
static int cfg_split_at(CFG *cfg, uint64_t target)
{
    for (size_t bi = 0; bi < cfg->nblocks; ++bi) {
        RBlock *b = &cfg->blocks[bi];
        if (target <= b->start || target >= b->end)
            continue;
        uint32_t first = b->first_insn;
        uint32_t count = b->insn_count;
        uint32_t k = 0;
        int found = 0;
        for (uint32_t i = 0; i < count; ++i) {
            if (cfg->insns[first + i].va == target) {
                k = first + i;
                found = 1;
                break;
            }
        }
        if (!found)
            return 0;
        RBlock suffix = *b;
        suffix.start = target;
        suffix.first_insn = k;
        suffix.insn_count = (first + count) - k;
        uint64_t old_end = b->end;
        b->end = target;
        b->insn_count = k - first;
        b->succ_count = 0;
        b->succ_va[0] = b->succ_va[1] = 0;
        b->succ_kind[0] = b->succ_kind[1] = 0;
        b->unresolved_indirect = 0;
        cfg_add_edge(cfg, b, target, 1);
        suffix.end = old_end;
        if (cfg->nblocks == cfg->capblocks) {
            size_t nc = cfg->capblocks ? cfg->capblocks * 2 : 16;
            RBlock *next = realloc(cfg->blocks, nc * sizeof *next);
            if (!next)
                return 0;
            cfg->blocks = next;
            cfg->capblocks = nc;
        }
        cfg->blocks[cfg->nblocks++] = suffix;
        return 1;
    }
    return 0;
}

static RBlock *cfg_new_block(CFG *cfg, uint64_t start)
{
    if (cfg->nblocks == AN_MAX_CFG_BLOCKS) {
        cfg->stop = 1;
        snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "block_limit");
        return NULL;
    }
    if (cfg->nblocks == cfg->capblocks) {
        size_t nc = cfg->capblocks ? cfg->capblocks * 2 : 16;
        RBlock *next = realloc(cfg->blocks, nc * sizeof *next);
        if (!next) {
            cfg->stop = 1;
            snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "allocation_failed");
            return NULL;
        }
        cfg->blocks = next;
        cfg->capblocks = nc;
    }
    RBlock *b = &cfg->blocks[cfg->nblocks++];
    memset(b, 0, sizeof *b);
    b->start = start;
    b->end = start;
    b->first_insn = (uint32_t)cfg->ninsns;
    return b;
}

static RInsn *cfg_add_insn(CFG *cfg)
{
    if (cfg->ninsns == AN_MAX_CFG_INSNS) {
        cfg->stop = 1;
        snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "instruction_limit");
        return NULL;
    }
    if (cfg->ninsns == cfg->capinsns) {
        size_t nc = cfg->capinsns ? cfg->capinsns * 2 : 64;
        RInsn *next = realloc(cfg->insns, nc * sizeof *next);
        if (!next) {
            cfg->stop = 1;
            snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "allocation_failed");
            return NULL;
        }
        cfg->insns = next;
        cfg->capinsns = nc;
    }
    return &cfg->insns[cfg->ninsns++];
}

static RCall *cfg_new_call(CFG *cfg, uint64_t site, uint64_t target, int direct)
{
    if (cfg->ncalls >= 4096)
        return NULL;
    if (cfg->ncalls == cfg->capcalls) {
        size_t nc = cfg->capcalls ? cfg->capcalls * 2 : 32;
        RCall *next = realloc(cfg->calls, nc * sizeof *next);
        if (!next)
            return NULL;
        cfg->calls = next;
        cfg->capcalls = nc;
    }
    RCall *c = &cfg->calls[cfg->ncalls++];
    memset(c, 0, sizeof *c);
    c->site = site;
    c->target = target;
    c->direct = (uint8_t)direct;
    return c;
}

static void cfg_add_call(CFG *cfg, uint64_t site, uint64_t target, int direct)
{
    cfg_new_call(cfg, site, target, direct);
}

static void cfg_add_import_call(CFG *cfg, uint64_t site, uint64_t got,
                                const uint8_t *name, size_t name_len, int tail)
{
    RCall *c = cfg_new_call(cfg, site, got, 0);
    if (!c)
        return;
    c->name = name;
    c->name_len = name_len;
    c->import = 1;
    c->tail = (uint8_t)tail;
}

static void cfg_add_edge(CFG *cfg, RBlock *b, uint64_t target, uint8_t kind)
{
    (void)cfg;
    for (size_t i = 0; i < b->succ_count; ++i)
        if (b->succ_va[i] == target)
            return;
    if (b->succ_count < 2) {
        b->succ_va[b->succ_count] = target;
        b->succ_kind[b->succ_count] = kind;
        b->succ_count++;
    }
}

static int reg_canon_idx(unsigned reg)
{
    const char *n = cs_reg_name(G.cfg_handle, reg);
    if (!n || !*n)
        return -1;
    static const char *const names[16][5] = {
        {"rax","eax","ax","al","ah"}, {"rbx","ebx","bx","bl","bh"},
        {"rcx","ecx","cx","cl","ch"}, {"rdx","edx","dx","dl","dh"},
        {"rsi","esi","si","sil",NULL}, {"rdi","edi","di","dil",NULL},
        {"rbp","ebp","bp","bpl",NULL}, {"rsp","esp","sp","spl",NULL},
        {"r8","r8d","r8w","r8b",NULL}, {"r9","r9d","r9w","r9b",NULL},
        {"r10","r10d","r10w","r10b",NULL}, {"r11","r11d","r11w","r11b",NULL},
        {"r12","r12d","r12w","r12b",NULL}, {"r13","r13d","r13w","r13b",NULL},
        {"r14","r14d","r14w","r14b",NULL}, {"r15","r15d","r15w","r15b",NULL},
    };
    for (int i = 0; i < 16; ++i) {
        for (int k = 0; k < 5 && names[i][k]; ++k) {
            if (!strcmp(n, names[i][k]))
                return i;
        }
    }
    return -1;
}

static int jt_mem_base(const cs_insn *ci, const cs_x86_op *op, const JTReg regs[16],
                       uint64_t *base_out)
{
    if (op->mem.base == X86_REG_RIP) {
        *base_out = (uint64_t)(ci->address + ci->size + (uint64_t)op->mem.disp);
        return 1;
    }
    if (op->mem.base == X86_REG_INVALID) {
        *base_out = (uint64_t)op->mem.disp;
        return 1;
    }
    int bi = reg_canon_idx(op->mem.base);
    if (bi < 0 || regs[bi].kind != 1)
        return 0;
    *base_out = regs[bi].addr + (uint64_t)op->mem.disp;
    return 1;
}

static void jt_step(const cs_insn *ci, JTReg regs[16], int reg_bound[16],
                    int *lastcmp_reg, int64_t *lastcmp_val)
{
    if (!ci->detail)
        return;
    const cs_x86 *x = &ci->detail->x86;
    const char *mn = ci->mnemonic;
    if ((!strcmp(mn, "cmp") || !strcmp(mn, "sub")) && x->op_count >= 2
        && x->operands[0].type == X86_OP_REG
        && x->operands[1].type == X86_OP_IMM) {
        int ri = reg_canon_idx(x->operands[0].reg);
        if (ri >= 0) {
            *lastcmp_reg = ri;
            *lastcmp_val = x->operands[1].imm;
            if (x->operands[1].imm >= 0 && x->operands[1].imm <= 255)
                reg_bound[ri] = (int)x->operands[1].imm + 1;
            else
                reg_bound[ri] = 0;
        }
    }
    if (!strcmp(mn, "lea") && x->op_count >= 2
        && x->operands[0].type == X86_OP_REG
        && x->operands[1].type == X86_OP_MEM) {
        int di = reg_canon_idx(x->operands[0].reg);
        if (di < 0) return;
        const cs_x86_op *op = &x->operands[1];
        uint64_t addr = 0;
        int ok = 0;
        if (op->mem.base == X86_REG_RIP) {
            addr = (uint64_t)(ci->address + ci->size + (uint64_t)op->mem.disp);
            ok = 1;
        } else if (op->mem.base == X86_REG_INVALID) {
            addr = (uint64_t)op->mem.disp;
            ok = 1;
        } else {
            int bi = reg_canon_idx(op->mem.base);
            if (bi >= 0 && regs[bi].kind == 1) {
                addr = regs[bi].addr + (uint64_t)op->mem.disp;
                ok = 1;
            }
        }
        memset(&regs[di], 0, sizeof regs[di]);
        reg_bound[di] = 0;
        if (ok) {
            regs[di].kind = 1;
            regs[di].addr = addr;
        }
        return;
    }
    if ((!strcmp(mn, "mov") || !strcmp(mn, "movabs")
         || !strcmp(mn, "movsxd") || !strcmp(mn, "movsx") || !strcmp(mn, "movzx"))
        && x->op_count >= 2 && x->operands[0].type == X86_OP_REG) {
        int di = reg_canon_idx(x->operands[0].reg);
        if (di < 0) return;
        const cs_x86_op *src = &x->operands[1];
        JTReg nr;
        memset(&nr, 0, sizeof nr);
        if (src->type == X86_OP_IMM) {
            nr.kind = 1;
            nr.addr = (uint64_t)src->imm;
            reg_bound[di] = 0;
        } else if (src->type == X86_OP_REG) {
            int si = reg_canon_idx(src->reg);
            if (si >= 0) {
                nr = regs[si];
                reg_bound[di] = reg_bound[si];
            } else {
                reg_bound[di] = 0;
            }
        } else if (src->type == X86_OP_MEM && src->mem.index != X86_REG_INVALID) {
            int ix = reg_canon_idx(src->mem.index);
            uint64_t base = 0;
            if (ix >= 0 && jt_mem_base(ci, src, regs, &base)) {
                nr.kind = 2;
                nr.entry_size = (uint8_t)src->size;
                nr.scale = (uint8_t)(src->mem.scale ? src->mem.scale : src->size);
                nr.sign_extend = (uint8_t)(!strcmp(mn, "movsxd") || !strcmp(mn, "movsx"));
                nr.index_reg = (uint8_t)ix;
                nr.bound = (uint16_t)(reg_bound[ix] > 0 ? reg_bound[ix]
                                      : (*lastcmp_reg == ix ? (int)*lastcmp_val + 1 : 0));
                nr.addr = base;
            }
            reg_bound[di] = 0;
        } else {
            reg_bound[di] = 0;
        }
        regs[di] = nr;
        return;
    }
    if (!strcmp(mn, "add") && x->op_count >= 2
        && x->operands[0].type == X86_OP_REG) {
        int di = reg_canon_idx(x->operands[0].reg);
        if (di < 0) return;
        if (x->operands[1].type == X86_OP_REG) {
            int si = reg_canon_idx(x->operands[1].reg);
            if (si >= 0 && regs[di].kind == 2 && regs[si].kind == 1) {
                regs[di].kind = 3;
                regs[di].add_base = regs[si].addr;
                return;
            }
        } else if (x->operands[1].type == X86_OP_IMM && regs[di].kind == 1) {
            regs[di].addr += (uint64_t)x->operands[1].imm;
            return;
        }
        regs[di].kind = 0;
        reg_bound[di] = 0;
        return;
    }
    if (!strcmp(mn, "call") || !strcmp(mn, "syscall")) {
        memset(regs, 0, 16 * sizeof *regs);
        memset(reg_bound, 0, 16 * sizeof *reg_bound);
        *lastcmp_reg = -1;
        return;
    }
    if (x->op_count >= 1 && x->operands[0].type == X86_OP_REG) {
        if (!strcmp(mn, "cmp") || !strcmp(mn, "test") || !strcmp(mn, "push")
            || !strcmp(mn, "jmp") || !strncmp(mn, "j", 1) || !strcmp(mn, "call")
            || !strcmp(mn, "ret") || !strcmp(mn, "nop") || !strcmp(mn, "endbr64")) {
            /* not a general register write */
        } else {
            int di = reg_canon_idx(x->operands[0].reg);
            if (di >= 0) {
                regs[di].kind = 0;
                reg_bound[di] = 0;
            }
        }
    }
}

static int cfg_add_jumptable(CFG *cfg, uint64_t from, uint64_t site, uint64_t base,
                             uint8_t index_reg, uint64_t *targets, uint32_t count,
                             uint64_t *cases, uint32_t case_count)
{
    if (count == 0 || cfg->njtables >= 256)
        return 0;
    if (cfg->njtables == cfg->capjtables) {
        size_t nc = cfg->capjtables ? cfg->capjtables * 2 : 4;
        RJumpTable *next = realloc(cfg->jtables, nc * sizeof *next);
        if (!next)
            return 0;
        cfg->jtables = next;
        cfg->capjtables = nc;
    }
    uint64_t *copy = malloc(count * sizeof *copy);
    uint64_t *case_copy = case_count ? malloc(case_count * sizeof *case_copy) : NULL;
    if (!copy || (case_count && !case_copy)) {
        free(copy);
        free(case_copy);
        return 0;
    }
    memcpy(copy, targets, count * sizeof *copy);
    if (case_count)
        memcpy(case_copy, cases, case_count * sizeof *case_copy);
    RJumpTable *t = &cfg->jtables[cfg->njtables++];
    memset(t, 0, sizeof *t);
    t->from = from;
    t->site = site;
    t->table_base = base;
    t->index_reg = index_reg;
    t->count = count;
    t->case_count = case_count;
    t->targets = copy;
    t->case_targets = case_copy;
    return 1;
}

static int cfg_try_jumptable(CFG *cfg, const cs_insn *ci, RBlock *b,
                             const JTReg regs[16], const int reg_bound[16],
                             int lastcmp_reg, int64_t lastcmp_val,
                             WorkList *wl, uint64_t start, uint64_t hard_end)
{
    if (!ci->detail || ci->detail->x86.op_count < 1)
        return 0;
    const cs_x86_op *op = &ci->detail->x86.operands[0];
    int index_reg = -1;
    uint64_t table_base = 0;
    unsigned entry_size = 0, scale = 0;
    int sign_extend = 0, has_add = 0;
    uint64_t add_base = 0;
    int bound = 0;
    if (op->type == X86_OP_REG) {
        int ri = reg_canon_idx(op->reg);
        if (ri < 0)
            return 0;
        const JTReg *r = &regs[ri];
        if (r->kind != 2 && r->kind != 3)
            return 0;
        index_reg = r->index_reg;
        table_base = r->addr;
        entry_size = r->entry_size;
        scale = r->scale;
        sign_extend = r->sign_extend;
        bound = r->bound;
        if (r->kind == 3) {
            has_add = 1;
            add_base = r->add_base;
        }
    } else if (op->type == X86_OP_MEM) {
        if (op->mem.index == X86_REG_INVALID)
            return 0;
        index_reg = reg_canon_idx(op->mem.index);
        if (index_reg < 0)
            return 0;
        if (op->mem.base == X86_REG_RIP) {
            table_base = (uint64_t)(ci->address + ci->size + (uint64_t)op->mem.disp);
        } else if (op->mem.base == X86_REG_INVALID) {
            table_base = (uint64_t)op->mem.disp;
        } else {
            int bi = reg_canon_idx(op->mem.base);
            if (bi < 0 || regs[bi].kind != 1)
                return 0;
            table_base = regs[bi].addr + (uint64_t)op->mem.disp;
        }
        entry_size = op->size;
        scale = op->mem.scale ? (unsigned)op->mem.scale : entry_size;
        sign_extend = 0;
        bound = index_reg >= 0 && index_reg < 16 ? reg_bound[index_reg] : 0;
    } else {
        return 0;
    }
    if (entry_size != 4 && entry_size != 8)
        return 0;
    if (scale == 0)
        scale = entry_size;
    if (bound < 0 && lastcmp_reg == index_reg && lastcmp_val >= 0 && lastcmp_val <= 255)
        bound = (int)lastcmp_val + 1;
    else if (bound == 0 && lastcmp_reg == index_reg && lastcmp_val >= 0 && lastcmp_val <= 255)
        bound = (int)lastcmp_val + 1;
    if (bound <= 0 || bound > 256)
        return 0;
    uint32_t count = (uint32_t)bound;
    uint64_t targets[256];
    uint64_t cases[256];
    memset(cases, 0, sizeof cases);
    uint32_t ntargets = 0, ncases = 0;
    for (uint32_t i = 0; i < count; ++i) {
        uint64_t foff = 0, avail = 0;
        uint64_t loc = table_base + (uint64_t)i * scale;
        if (!va_to_file(loc, &foff, &avail) || avail < entry_size)
            break;
        uint64_t entry = entry_size == 4 ? (uint64_t)rex_rd32(G.map + foff)
                                        : rex_rd64(G.map + foff);
        if (entry_size == 4 && sign_extend)
            entry = (uint64_t)(int64_t)(int32_t)(uint32_t)entry;
        uint64_t target = has_add ? add_base + entry : entry;
        if (target < start || (hard_end && target >= hard_end) || !is_exec_va(target))
            continue;
        cases[i] = target;
        ncases = i + 1;
        int dup = 0;
        for (uint32_t k = 0; k < ntargets; ++k)
            if (targets[k] == target) { dup = 1; break; }
        if (!dup)
            targets[ntargets++] = target;
    }
    if (ntargets == 0)
        return 0;
    if (!cfg_add_jumptable(cfg, b->start, ci->address, table_base,
                           index_reg < 0 ? 0xff : (uint8_t)index_reg,
                           targets, ntargets, cases, ncases))
        return 0;
    for (uint32_t i = 0; i < ntargets; ++i) {
        if (!wl_push(wl, targets[i])) {
            cfg->stop = 1;
            snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "allocation_failed");
            break;
        }
    }
    return 1;
}

static int insn_imm_target(const cs_insn *insn, uint64_t *target)
{
    if (!insn->detail || insn->detail->x86.op_count == 0)
        return 0;
    const cs_x86_op *op = &insn->detail->x86.operands[0];
    if (op->type != X86_OP_IMM)
        return 0;
    *target = (uint64_t)op->imm;
    return 1;
}

static int insn_rip_mem_target(const cs_insn *insn, uint64_t *target)
{
    if (!insn->detail || insn->detail->x86.op_count == 0)
        return 0;
    const cs_x86_op *op = &insn->detail->x86.operands[0];
    if (op->type != X86_OP_MEM || op->mem.base != X86_REG_RIP)
        return 0;
    *target = (uint64_t)(insn->address + insn->size + (uint64_t)op->mem.disp);
    return 1;
}

static int insn_is_call(const cs_insn *insn)
{
    return insn->id == X86_INS_CALL || cs_insn_group(G.cfg_handle, insn, CS_GRP_CALL);
}

static int insn_is_ret(const cs_insn *insn)
{
    return insn->id == X86_INS_RET || insn->id == X86_INS_RETF
        || insn->id == X86_INS_IRET || insn->id == X86_INS_IRETD
        || insn->id == X86_INS_IRETQ || cs_insn_group(G.cfg_handle, insn, CS_GRP_RET);
}

static int insn_is_unconditional_jmp(const cs_insn *insn)
{
    return insn->id == X86_INS_JMP;
}

static int insn_is_jump(const cs_insn *insn)
{
    return cs_insn_group(G.cfg_handle, insn, CS_GRP_JUMP);
}

static int insn_is_terminal(const cs_insn *insn)
{
    return insn->id == X86_INS_UD2 || insn->id == X86_INS_HLT
        || insn->id == X86_INS_INT3 || insn->id == X86_INS_RET
        || insn->id == X86_INS_IRET || insn->id == X86_INS_IRETQ;
}

/* True when target is inside the current function's allowed code range. */
static int cfg_target_in_function(uint64_t start, uint64_t end, uint64_t target)
{
    if (target < start)
        return 0;
    if (end && target >= end)
        return 0;
    if (!end && target != start) {
        uint64_t es = 0, ee = 0;
        if (eh_lookup(target, &es, &ee) && es != start)
            return 0;
    }
    return 1;
}

static int cfg_parse(uint64_t start, uint64_t end, CFG *cfg)
{
    memset(cfg, 0, sizeof *cfg);
    cfg->func_start = start;
    cfg->func_end = end;
    snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "complete");
    if (!is_exec_va(start))
        return 0;
    if (!cfg_ensure_handle())
        return 0;
    uint64_t hard_end = end;
    if (!hard_end) {
        uint64_t nxt = 0;
        if (eh_next_start(start, &nxt) && nxt > start && nxt - start < (1ull << 24))
            hard_end = nxt;
    }
    WorkList wl = {0};
    if (!wl_push(&wl, start))
        return 0;
    size_t wi = 0;
    while (wi < wl.count && !cfg->stop) {
        uint64_t bstart = wl.items[wi++];
        if (cfg_block_index(cfg, bstart) >= 0)
            continue;
        cfg_split_at(cfg, bstart);
        if (cfg_block_index(cfg, bstart) >= 0)
            continue;
        if (!cfg_target_in_function(start, hard_end, bstart))
            continue;
        RBlock *b = cfg_new_block(cfg, bstart);
        if (!b)
            break;
        JTReg jtregs[16];
        memset(jtregs, 0, sizeof jtregs);
        int reg_bound[16];
        memset(reg_bound, 0, sizeof reg_bound);
        for (size_t pi = 0; pi < cfg->nblocks; ++pi) {
            const RBlock *pb = &cfg->blocks[pi];
            if (!pb->cmp_valid || pb->start == bstart)
                continue;
            for (uint8_t e = 0; e < pb->succ_count; ++e) {
                if (pb->succ_va[e] == bstart && pb->succ_kind[e] != 4) {
                    int pi_reg = pb->cmp_reg;
                    if (reg_bound[pi_reg] == 0 || pb->cmp_bound < reg_bound[pi_reg])
                        reg_bound[pi_reg] = pb->cmp_bound;
                }
            }
        }
        int lastcmp_reg = -1;
        int64_t lastcmp_val = 0;
        uint64_t va = bstart;
        int stop_block = 0;
        while (!stop_block && !cfg->stop) {
            if (hard_end && va >= hard_end) {
                stop_block = 1;
                break;
            }
            if (va != bstart && (cfg_block_index(cfg, va) >= 0 || wl_contains(&wl, va))) {
                cfg_add_edge(cfg, b, va, 1);
                stop_block = 1;
                break;
            }
            if (cfg->bytes_decoded >= AN_MAX_CFG_BYTES) {
                cfg->stop = 1;
                snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "byte_limit");
                break;
            }
            uint64_t foff = 0, avail = 0;
            if (!va_to_file(va, &foff, &avail) || avail == 0) {
                if (cfg->stop == 0 && cfg->nblocks == 1) {
                    cfg->stop = 1;
                    snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "unmapped");
                }
                break;
            }
            size_t left = (size_t)(avail < 15 ? avail : 15);
            const uint8_t *ptr = G.map + foff;
            uint64_t addr = va;
            if (!cs_disasm_iter(G.cfg_handle, &ptr, &left, &addr, G.cfg_insn)) {
                if (cs_errno(G.cfg_handle) != CS_ERR_OK) {
                    cfg_reset_handle();
                    cfg->stop = 1;
                    snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "decoder_error");
                } else if (cfg->stop == 0) {
                    cfg->stop = 1;
                    snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "undecodable");
                }
                break;
            }
            const cs_insn *ci = G.cfg_insn;
            if (!ci->size || ci->size > 15 || ci->size > avail) {
                cfg->stop = 1;
                snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "undecodable");
                break;
            }
            RInsn *ri = cfg_add_insn(cfg);
            if (!ri)
                break;
            memset(ri, 0, sizeof *ri);
            ri->va = va;
            ri->file_off = foff;
            ri->size = ci->size;
            memcpy(ri->bytes, G.map + foff, ci->size);
            const char *mn_end = memchr(ci->mnemonic, 0, sizeof ci->mnemonic);
            const char *op_end = memchr(ci->op_str, 0, sizeof ci->op_str);
            size_t mn_len = mn_end ? (size_t)(mn_end - ci->mnemonic) : 0;
            size_t op_len = op_end ? (size_t)(op_end - ci->op_str) : 0;
            if (mn_len >= sizeof ri->mnemonic) mn_len = sizeof ri->mnemonic - 1;
            if (op_len >= sizeof ri->operands) op_len = sizeof ri->operands - 1;
            memcpy(ri->mnemonic, ci->mnemonic, mn_len);
            ri->mnemonic[mn_len] = 0;
            memcpy(ri->operands, ci->op_str, op_len);
            ri->operands[op_len] = 0;
            cfg->bytes_decoded += ci->size;
            va += ci->size;
            b->end = va;
            if (va > cfg->computed_end)
                cfg->computed_end = va;

            uint64_t target = 0;
            int has_target = insn_imm_target(ci, &target);
            jt_step(ci, jtregs, reg_bound, &lastcmp_reg, &lastcmp_val);
            if (insn_is_call(ci)) {
                if (has_target) {
                    cfg_add_call(cfg, ri->va, target, 1);
                } else {
                    uint64_t got = 0;
                    const GotRel *gr = NULL;
                    if (insn_rip_mem_target(ci, &got))
                        gr = got_lookup(got);
                    if (gr) {
                        cfg_add_import_call(cfg, ri->va, got, gr->name, gr->name_len, 0);
                    } else {
                        cfg_add_call(cfg, ri->va, 0, 0);
                        cfg->has_indirect_call = 1;
                    }
                }
                continue;
            }
            if (insn_is_ret(ci) || insn_is_terminal(ci)) {
                stop_block = 1;
                break;
            }
            if (insn_is_jump(ci)) {
                if (insn_is_unconditional_jmp(ci)) {
                    if (has_target) {
                        uint8_t kind = cfg_target_in_function(start, hard_end, target) ? 3 : 4;
                        cfg_add_edge(cfg, b, target, kind);
                        if (kind == 3) {
                            if (!wl_push(&wl, target)) {
                                cfg->stop = 1;
                                snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "allocation_failed");
                            }
                        } else {
                            /* Tail jump to another function: record as a call-like edge. */
                            cfg_add_call(cfg, ri->va, target, 1);
                            if (cfg->ncalls) cfg->calls[cfg->ncalls - 1].tail = 1;
                        }
                    } else if (!cfg_try_jumptable(cfg, ci, b, jtregs, reg_bound,
                                                   lastcmp_reg, lastcmp_val,
                                                   &wl, start, hard_end)) {
                        uint64_t got = 0;
                        const GotRel *gr = NULL;
                        if (insn_rip_mem_target(ci, &got))
                            gr = got_lookup(got);
                        if (gr) {
                            cfg_add_import_call(cfg, ri->va, got, gr->name, gr->name_len, 1);
                        } else {
                            cfg->has_unresolved_jump = 1;
                            b->unresolved_indirect = 1;
                        }
                    }
                    stop_block = 1;
                    break;
                }
                /* Conditional branch / loop. */
                if (has_target) {
                    uint8_t kind = cfg_target_in_function(start, hard_end, target) ? 2 : 4;
                    cfg_add_edge(cfg, b, target, kind);
                    if (kind == 2) {
                        if (!wl_push(&wl, target)) {
                            cfg->stop = 1;
                            snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "allocation_failed");
                        }
                    }
                } else {
                    b->unresolved_indirect = 1;
                }
                if (hard_end && va >= hard_end) {
                    stop_block = 1;
                    break;
                }
                cfg_add_edge(cfg, b, va, 1);
                if (!wl_push(&wl, va)) {
                    cfg->stop = 1;
                    snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "allocation_failed");
                }
                stop_block = 1;
                break;
            }
        }
        b->insn_count = (uint32_t)(cfg->ninsns - b->first_insn);
        if (lastcmp_reg >= 0 && lastcmp_reg < 16 && reg_bound[lastcmp_reg] > 0) {
            b->cmp_valid = 1;
            b->cmp_reg = (uint8_t)lastcmp_reg;
            b->cmp_bound = (uint16_t)reg_bound[lastcmp_reg];
        }
        if (b->insn_count == 0) {
            cfg->nblocks--;
        }
    }
    free(wl.items);
    if (cfg->stop == 0) {
        if (cfg->computed_end == 0)
            snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "empty");
        else if (!end)
            cfg->func_end = cfg->computed_end;
    }
    return cfg->nblocks > 0;
}

/* Function / CFG / callgraph / references queries                           */

static void emit_func_name(Buf *out, const RexFunc *f)
{
    if (f && f->name && f->name_len > 0) {
        buf_json_str(out, f->name, f->name_len);
        return;
    }
    uint64_t addr = f ? f->addr : 0;
    uint64_t v = addr;
    char tmp[32];
    int n = 0;
    tmp[n++] = 's'; tmp[n++] = 'u'; tmp[n++] = 'b'; tmp[n++] = '_';
    char digits[20];
    int dn = 0;
    do {
        digits[dn++] = "0123456789abcdef"[v & 15];
        v >>= 4;
    } while (v);
    while (dn > 0 && n < (int)sizeof tmp - 1)
        tmp[n++] = digits[--dn];
    buf_ch(out, '"');
    buf_put(out, tmp, (size_t)n);
    buf_ch(out, '"');
}

static void emit_sources(Buf *out, uint16_t source, int *first)
{
    buf_key(out, "sources", first);
    buf_ch(out, '[');
    int sf = 1;
    const struct { uint16_t bit; const char *name; } srcs[] = {
        { FUNC_SRC_SYMBOL, "symbol" },
        { FUNC_SRC_EH_FRAME, "eh_frame" },
        { FUNC_SRC_ENTRY, "entry" },
        { FUNC_SRC_INIT_ARRAY, "init_array" },
        { FUNC_SRC_PLT, "plt" },
        { FUNC_SRC_CALL, "call" },
        { FUNC_SRC_ADDR, "address" },
    };
    for (size_t i = 0; i < sizeof srcs / sizeof srcs[0]; ++i) {
        if (!(source & srcs[i].bit))
            continue;
        if (!sf) buf_ch(out, ',');
        sf = 0;
        buf_json_cstr(out, srcs[i].name, strlen(srcs[i].name));
    }
    buf_ch(out, ']');
}

static int function_index_for_lookup(uint64_t va, RexFunc *tmp, int *is_tmp)
{
    *is_tmp = 0;
    size_t idx = 0;
    if (func_find_containing(va, &idx))
        return (int)idx;
    uint64_t start = 0, end = 0;
    if (eh_lookup(va, &start, &end)) {
        if (func_find_exact(start, &idx))
            return (int)idx;
        if (func_find_containing(va, &idx))
            return (int)idx;
    }
    if (func_find_exact(va, &idx))
        return (int)idx;
    if (!is_exec_va(va))
        return -1;
    memset(tmp, 0, sizeof *tmp);
    tmp->addr = va;
    tmp->source = FUNC_SRC_ADDR;
    *is_tmp = 1;
    return -2;
}

static int find_name_for_target(uint64_t target, const uint8_t **nm, size_t *nl)
{
    uint8_t bind = 0, ty = 0;
    if (symbol_name_for_va(target, nm, nl, &bind, &ty))
        return 1;
    uint64_t st = 0, en = 0;
    return plt_name_for_va(target, &st, &en, nm, nl);
}

static void emit_calls(Buf *out, const CFG *cfg)
{
    buf_ch(out, '[');
    for (size_t i = 0; i < cfg->ncalls; ++i) {
        const RCall *c = &cfg->calls[i];
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int f = 1;
        buf_hex_field(out, "site", c->site, &f);
        if (c->direct && c->target) {
            buf_hex_field(out, "target", c->target, &f);
            buf_key(out, "kind", &f);
            buf_json_cstr(out, c->tail ? "tail_call" : "call", c->tail ? 9 : 4);
            const uint8_t *nm = NULL;
            size_t nl = 0;
            if (find_name_for_target(c->target, &nm, &nl)) {
                buf_key(out, "name", &f);
                buf_json_str(out, nm, nl);
            }
        } else if (c->import && c->name) {
            buf_hex_field(out, "got", c->target, &f);
            buf_key(out, "kind", &f);
            buf_json_cstr(out, c->tail ? "tail_import_call" : "import_call",
                          c->tail ? 16 : 11);
            buf_key(out, "name", &f);
            buf_json_str(out, c->name, c->name_len);
        } else {
            buf_key(out, "kind", &f);
            buf_json_cstr(out, "indirect", 8);
        }
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
}

static void emit_cfg_instructions(Buf *out, const CFG *cfg, uint32_t first, uint32_t count)
{
    static const char hx[] = "0123456789abcdef";
    buf_ch(out, '[');
    for (uint32_t i = 0; i < count; ++i) {
        const RInsn *ri = &cfg->insns[first + i];
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int f = 1;
        buf_hex_field(out, "va", ri->va, &f);
        buf_hex_field(out, "file_offset", ri->file_off, &f);
        buf_key(out, "bytes", &f);
        buf_ch(out, '"');
        for (uint8_t k = 0; k < ri->size; ++k) {
            buf_ch(out, hx[ri->bytes[k] >> 4]);
            buf_ch(out, hx[ri->bytes[k] & 15]);
        }
        buf_ch(out, '"');
        buf_key(out, "mnemonic", &f);
        buf_json_cstr(out, ri->mnemonic, strlen(ri->mnemonic));
        buf_key(out, "operands", &f);
        buf_json_cstr(out, ri->operands, strlen(ri->operands));
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
}

static void emit_cfg_json(Buf *out, const RexFunc *f, const CFG *cfg)
{
    buf_ch(out, '{');
    int first = 1;
    buf_dec_field(out, "schema_version", 1, &first);
    buf_hex_field(out, "addr", f->addr, &first);
    uint64_t end = cfg->computed_end > f->end ? cfg->computed_end : f->end;
    if (end) buf_hex_field(out, "end", end, &first);
    buf_key(out, "name", &first);
    emit_func_name(out, f);
    buf_bool_field(out, "symbol", f->name != NULL && f->name_len > 0, &first);
    emit_sources(out, f->source, &first);
    buf_key(out, "blocks", &first);
    buf_ch(out, '[');
    for (size_t i = 0; i < cfg->nblocks; ++i) {
        const RBlock *b = &cfg->blocks[i];
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int bf = 1;
        buf_hex_field(out, "start", b->start, &bf);
        buf_hex_field(out, "end", b->end, &bf);
        buf_key(out, "edges", &bf);
        buf_ch(out, '[');
        int edge_first = 1;
        for (uint8_t e = 0; e < b->succ_count; ++e) {
            if (!edge_first) buf_ch(out, ',');
            edge_first = 0;
            buf_ch(out, '{');
            int ef = 1;
            buf_hex_field(out, "target", b->succ_va[e], &ef);
            const char *kind = b->succ_kind[e] == 1 ? "fallthrough" :
                               b->succ_kind[e] == 2 ? "branch" :
                               b->succ_kind[e] == 3 ? "jump" : "external";
            buf_key(out, "kind", &ef);
            buf_json_cstr(out, kind, strlen(kind));
            buf_ch(out, '}');
        }
        for (size_t jt = 0; jt < cfg->njtables; ++jt) {
            const RJumpTable *t = &cfg->jtables[jt];
            if (t->from != b->start)
                continue;
            for (uint32_t k = 0; k < t->count; ++k) {
                if (!edge_first) buf_ch(out, ',');
                edge_first = 0;
                buf_ch(out, '{');
                int ef = 1;
                buf_hex_field(out, "target", t->targets[k], &ef);
                buf_key(out, "kind", &ef);
                buf_json_cstr(out, "jump_table", 10);
                buf_ch(out, '}');
            }
        }
        buf_ch(out, ']');
        for (size_t jt = 0; jt < cfg->njtables; ++jt) {
            if (cfg->jtables[jt].from == b->start) {
                buf_hex_field(out, "jump_table_base", cfg->jtables[jt].table_base, &bf);
                break;
            }
        }
        if (b->unresolved_indirect) {
            buf_bool_field(out, "unresolved_indirect", 1, &bf);
        }
        buf_key(out, "instructions", &bf);
        emit_cfg_instructions(out, cfg, b->first_insn, b->insn_count);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_key(out, "calls", &first);
    emit_calls(out, cfg);
    buf_dec_field(out, "jump_tables", cfg->njtables, &first);
    buf_key(out, "stop_reason", &first);
    buf_json_cstr(out, cfg->stop_reason, strlen(cfg->stop_reason));
    buf_bool_field(out, "indirect_calls", cfg->has_indirect_call, &first);
    buf_bool_field(out, "unresolved_jumps", cfg->has_unresolved_jump, &first);
    buf_ch(out, '}');
}

typedef struct {
    uint64_t addr;
    uint64_t end;
    const uint8_t *strtab;
    uint64_t strsz;
    uint32_t name_off;
    uint16_t source;
    uint8_t binding;
    uint8_t sym_type;
    uint8_t has_name;
} FastRow;

static void fast_row_merge_into(FastRow *dst, const FastRow *src)
{
    dst->source |= src->source;
    if (src->end > dst->end)
        dst->end = src->end;
    if (src->sym_type > dst->sym_type)
        dst->sym_type = src->sym_type;
    if (src->has_name == 2) {
        if (dst->has_name == 0) {
            dst->strtab = src->strtab;
            dst->strsz = src->strsz;
            dst->has_name = 2;
        }
    } else if (src->has_name == 1) {
        if (dst->has_name == 0
            || (dst->has_name == 1 && src->binding > dst->binding)) {
            dst->strtab = src->strtab;
            dst->strsz = src->strsz;
            dst->name_off = src->name_off;
            dst->binding = src->binding;
            dst->has_name = 1;
        }
    }
}

typedef struct {
    uint64_t addr;
    uint16_t source;
} FastExtra;

static int fast_extra_compare(const void *a, const void *b)
{
    const FastExtra *fa = a, *fb = b;
    if (fa->addr < fb->addr) return -1;
    if (fa->addr > fb->addr) return 1;
    return 0;
}

static int eh_hdr_find_ge(EhHdrTable *t, uint64_t cursor, uint64_t *idx_out)
{
    uint64_t lo = 0, hi = G.eh_hdr.count;
    while (lo < hi) {
        uint64_t mid = lo + (hi - lo) / 2;
        uint64_t s = 0;
        if (!eh_hdr_start_at(t, mid, &s))
            return 0;
        if (s < cursor) lo = mid + 1; else hi = mid;
    }
    *idx_out = lo;
    return lo < G.eh_hdr.count;
}

static int write_fast_func_row(Buf *out, uint64_t addr, uint64_t end,
                               const uint8_t *nm, size_t nl,
                               uint16_t source, uint8_t sym_type, int first_row)
{
    if (!first_row) buf_ch(out, ',');
    buf_ch(out, '{');
    int ff = 1;
    buf_hex_field(out, "addr", addr, &ff);
    if (end > addr) {
        buf_hex_field(out, "end", end, &ff);
        buf_hex_field(out, "size", end - addr, &ff);
    }
    buf_key(out, "name", &ff);
    if (nm && nl > 0) {
        buf_json_str(out, nm, nl);
    } else {
        RexFunc synthetic = { .addr = addr };
        emit_func_name(out, &synthetic);
    }
    buf_bool_field(out, "symbol", nm != NULL && nl > 0, &ff);
    emit_sources(out, source, &ff);
    if (sym_type) buf_dec_field(out, "symbol_type", sym_type, &ff);
    buf_ch(out, '}');
    return 1;
}

/* Fast page listing: merge sorted .eh_frame_hdr starts, PLT stubs, seed
   addresses and symbol starts into one page without building the full table. */
typedef struct {
    const uint8_t *tab;
    const uint8_t *str;
    uint64_t strsz;
    uint64_t count;
} FastSymTable;

static int fast_key_compare(const void *a, const void *b)
{
    uint64_t ka = *(const uint64_t *)a, kb = *(const uint64_t *)b;
    return ka < kb ? -1 : ka > kb ? 1 : 0;
}

static void fast_keys_sort(uint64_t *keys, size_t n)
{
    if (n < 2)
        return;
    uint64_t *tmp = malloc(n * sizeof *tmp);
    if (!tmp) {
        qsort(keys, n, sizeof *keys, fast_key_compare);
        return;
    }
    for (int pass = 0; pass < 3; ++pass) {
        size_t counts[2048] = {0};
        unsigned shift = 32u + (unsigned)pass * 11u;
        for (size_t i = 0; i < n; ++i)
            counts[(keys[i] >> shift) & 0x7ffu]++;
        size_t sum = 0;
        for (size_t k = 0; k < 2048; ++k) {
            size_t c = counts[k];
            counts[k] = sum;
            sum += c;
        }
        for (size_t i = 0; i < n; ++i)
            tmp[counts[(keys[i] >> shift) & 0x7ffu]++] = keys[i];
        memcpy(keys, tmp, n * sizeof *keys);
    }
    free(tmp);
}

static size_t fast_keys_lower_bound(const uint64_t *keys, size_t n, uint64_t addr)
{
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if ((keys[mid] >> 32) < addr) lo = mid + 1; else hi = mid;
    }
    return lo;
}

static int emit_funcs_query_fast(Buf *out, uint64_t cursor, uint64_t limit,
                                 const uint8_t *name, size_t name_len)
{
    if (name_len > 0)
        return 0; /* filtered queries use the complete function table path */
    ensure_eh_layout();
    EhHdrTable table;
    if (!eh_hdr_table_init(&table) || !G.eh_hdr.count)
        return 0;
    load_sections();
    load_phdrs();
    load_dynamic();
    load_plts();

    FastExtra *extras = NULL;
    size_t nextras = 0, capextras = 0;
    int extra_oom = 0;
    #define FAST_EXTRA_PUSH(ADDR, SRC) do { \
        if (nextras == capextras) { \
            size_t nc = capextras ? capextras * 2 : 64; \
            FastExtra *np = realloc(extras, nc * sizeof *np); \
            if (!np) { extra_oom = 1; break; } \
            extras = np; \
            capextras = nc; \
        } \
        extras[nextras++] = (FastExtra){ (ADDR), (SRC) }; \
    } while (0)
    if (G.e_entry)
        FAST_EXTRA_PUSH(G.e_entry, FUNC_SRC_ENTRY);
    if (G.dyn.loaded) {
        uint64_t arrays[3] = { G.dyn.init_array, G.dyn.fini_array, G.dyn.preinit_array };
        uint64_t sizes[3] = { G.dyn.init_arraysz, G.dyn.fini_arraysz, G.dyn.preinit_arraysz };
        for (int ai = 0; ai < 3 && !extra_oom; ++ai) {
            if (!arrays[ai] || !sizes[ai])
                continue;
            for (uint64_t off = 0; off + 8 <= sizes[ai]; off += 8) {
                uint64_t ptr = 0;
                if (!read_u64_va(arrays[ai] + off, &ptr))
                    break;
                if (ptr && ptr != UINT64_MAX) {
                    FAST_EXTRA_PUSH(ptr, FUNC_SRC_INIT_ARRAY);
                    if (extra_oom)
                        break;
                }
            }
        }
        if (!extra_oom && G.dyn.init)
            FAST_EXTRA_PUSH(G.dyn.init, FUNC_SRC_INIT_ARRAY);
        if (!extra_oom && G.dyn.fini)
            FAST_EXTRA_PUSH(G.dyn.fini, FUNC_SRC_INIT_ARRAY);
    } else {
        const RexSec *ia = find_section_name(".init_array");
        if (ia && !extra_oom) {
            for (uint64_t off = 0; off + 8 <= ia->size; off += 8) {
                uint64_t ptr = 0;
                if (!read_u64_va(ia->addr + off, &ptr))
                    break;
                if (ptr && ptr != UINT64_MAX) {
                    FAST_EXTRA_PUSH(ptr, FUNC_SRC_INIT_ARRAY);
                    if (extra_oom)
                        break;
                }
            }
        }
        const RexSec *fa = find_section_name(".fini_array");
        if (fa && !extra_oom) {
            for (uint64_t off = 0; off + 8 <= fa->size; off += 8) {
                uint64_t ptr = 0;
                if (!read_u64_va(fa->addr + off, &ptr))
                    break;
                if (ptr && ptr != UINT64_MAX) {
                    FAST_EXTRA_PUSH(ptr, FUNC_SRC_INIT_ARRAY);
                    if (extra_oom)
                        break;
                }
            }
        }
    }
    #undef FAST_EXTRA_PUSH
    if (extra_oom) {
        free(extras);
        return 0;
    }
    if (nextras > 1)
        qsort(extras, nextras, sizeof *extras, fast_extra_compare);

    FastSymTable tabs[4];
    size_t ntabs = 0;
    uint64_t total_syms = 0;
    if (G.sec_valid && G.secs) {
        for (size_t si = 0; si < G.shnum; ++si) {
            const RexSec *ss = &G.secs[si];
            if (ss->type != 2 && ss->type != 11)
                continue;
            if (ss->entsize != 24 || ss->off > G.size || ss->size > G.size - ss->off)
                continue;
            const RexSec *strsec = section_by_index(ss->link);
            if (!strsec || strsec->type != 3 || strsec->off > G.size
                || strsec->size > G.size - strsec->off)
                continue;
            uint64_t count = ss->size / 24;
            if (ntabs >= 4 || count > (1ull << 29)) {
                free(extras);
                return 0;
            }
            tabs[ntabs++] = (FastSymTable){ G.map + ss->off, G.map + strsec->off,
                                            strsec->size, count };
            total_syms += count;
        }
    }
    uint64_t *keys = NULL;
    size_t nkeys = 0;
    int all_low = 1;
    if (total_syms > 0) {
        if (total_syms > SIZE_MAX / sizeof *keys) {
            free(extras);
            return 0;
        }
        keys = malloc((size_t)total_syms * sizeof *keys);
        if (!keys) {
            free(extras);
            return 0;
        }
        for (size_t ti = 0; ti < ntabs; ++ti) {
            const FastSymTable *tb = &tabs[ti];
            for (uint64_t i = 0; i < tb->count; ++i) {
                const uint8_t *p = tb->tab + (size_t)i * 24;
                uint8_t ty = p[4] & 15;
                if (ty != 2 && ty != 10)
                    continue;
                uint16_t shndx = rex_rd16(p + 6);
                if (shndx == 0)
                    continue;
                uint64_t val = rex_rd64(p + 8);
                if (val == 0)
                    continue;
                if (G.sec_valid && shndx < G.shnum) {
                    if (!(G.secs[shndx].flags & 4))
                        continue;
                } else if (!is_exec_va(val)) {
                    continue;
                }
                if (val > 0xffffffffull) {
                    all_low = 0;
                    break;
                }
                keys[nkeys++] = (val << 32) | ((uint64_t)ti << 29) | i;
            }
            if (!all_low)
                break;
        }
    }
    if (!all_low) {
        free(keys);
        free(extras);
        return 0; /* high addresses fall back to the complete table path */
    }
    fast_keys_sort(keys, nkeys);

    size_t iplt = 0;
    if (cursor) {
        size_t lo = 0, hi = G.nplts;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (G.plts[mid].stub < cursor) lo = mid + 1; else hi = mid;
        }
        iplt = lo;
    }
    size_t iextra = 0;
    while (iextra < nextras && extras[iextra].addr < cursor)
        iextra++;
    uint64_t ihdr = 0;
    if (cursor)
        eh_hdr_find_ge(&table, cursor, &ihdr);
    uint64_t hdr_start = 0, hdr_fva = 0;
    int hdr_ok = ihdr < G.eh_hdr.count;
    if (hdr_ok && !eh_hdr_entry(&table, ihdr, &hdr_start, &hdr_fva))
        hdr_ok = 0;
    while (hdr_ok && hdr_start == 0) {
        ihdr++;
        hdr_ok = ihdr < G.eh_hdr.count && eh_hdr_entry(&table, ihdr, &hdr_start, &hdr_fva);
    }
    size_t ikeys = cursor ? fast_keys_lower_bound(keys, nkeys, cursor) : 0;

    buf_lit(out, "{\"schema_version\":1,\"items\":[");
    size_t nrows = 0;
    while (nrows < limit) {
        uint64_t s_hdr = hdr_ok ? hdr_start : UINT64_MAX;
        uint64_t s_plt = iplt < G.nplts ? G.plts[iplt].stub : UINT64_MAX;
        uint64_t s_ext = iextra < nextras ? extras[iextra].addr : UINT64_MAX;
        uint64_t s_sym = ikeys < nkeys ? (keys[ikeys] >> 32) : UINT64_MAX;
        uint64_t addr = s_hdr;
        if (s_plt < addr) addr = s_plt;
        if (s_ext < addr) addr = s_ext;
        if (s_sym < addr) addr = s_sym;
        if (addr == UINT64_MAX)
            break;
        FastRow row;
        memset(&row, 0, sizeof row);
        row.addr = addr;
        if (s_hdr == addr) {
            while (hdr_ok && hdr_start == addr) {
                row.source |= FUNC_SRC_EH_FRAME;
                uint64_t eo = 0, avail = 0;
                if (va_to_file(hdr_fva, &eo, &avail)) {
                    EhCtx ctx = eh_ctx();
                    RexFde fde;
                    if (parse_fde(&ctx, eo, &fde) && fde.end > row.end)
                        row.end = fde.end;
                }
                ihdr++;
                hdr_ok = ihdr < G.eh_hdr.count && eh_hdr_entry(&table, ihdr, &hdr_start, &hdr_fva);
                while (hdr_ok && hdr_start == 0) {
                    ihdr++;
                    hdr_ok = ihdr < G.eh_hdr.count && eh_hdr_entry(&table, ihdr, &hdr_start, &hdr_fva);
                }
            }
        }
        if (s_plt == addr) {
            while (iplt < G.nplts && G.plts[iplt].stub == addr) {
                if (row.has_name != 2) {
                    row.strtab = G.plts[iplt].name;
                    row.strsz = G.plts[iplt].name_len;
                    row.has_name = 2; /* PLT name is stored as a pointer */
                }
                if (row.sym_type < 2)
                    row.sym_type = 2;
                row.source |= FUNC_SRC_PLT;
                if (G.plts[iplt].end > row.end)
                    row.end = G.plts[iplt].end;
                iplt++;
            }
        }
        if (s_ext == addr) {
            while (iextra < nextras && extras[iextra].addr == addr) {
                row.source |= extras[iextra].source;
                iextra++;
            }
        }
        if (s_sym == addr) {
            while (ikeys < nkeys && (keys[ikeys] >> 32) == addr) {
                uint64_t key = keys[ikeys++];
                uint32_t ref = (uint32_t)key;
                unsigned ti = ref >> 29;
                uint32_t idx = ref & ((1u << 29) - 1);
                const FastSymTable *tb = &tabs[ti];
                const uint8_t *p = tb->tab + (size_t)idx * 24;
                uint8_t info = p[4];
                uint32_t name_off = rex_rd32(p);
                uint64_t sz = rex_rd64(p + 16);
                FastRow add;
                memset(&add, 0, sizeof add);
                add.addr = addr;
                add.end = sz > 0 && sz < UINT64_MAX - addr ? addr + sz : 0;
                add.strtab = tb->str;
                add.strsz = tb->strsz;
                add.name_off = name_off;
                add.binding = info >> 4;
                add.has_name = name_off != 0 ? 1 : 0;
                add.sym_type = info & 15;
                add.source = FUNC_SRC_SYMBOL;
                fast_row_merge_into(&row, &add);
            }
        }
        const uint8_t *nm = NULL;
        size_t nl = 0;
        if (row.has_name == 2) {
            nm = row.strtab;
            nl = (size_t)row.strsz;
        } else if (row.has_name == 1) {
            str_at(row.strtab, (size_t)row.strsz, row.name_off, &nm, &nl);
        }
        write_fast_func_row(out, row.addr, row.end, nm, nl, row.source,
                            row.sym_type, nrows == 0);
        nrows++;
    }
    uint64_t next = UINT64_MAX;
    if (hdr_ok && hdr_start < next) next = hdr_start;
    if (iplt < G.nplts && G.plts[iplt].stub < next) next = G.plts[iplt].stub;
    if (iextra < nextras && extras[iextra].addr < next) next = extras[iextra].addr;
    if (ikeys < nkeys && (keys[ikeys] >> 32) < next) next = keys[ikeys] >> 32;
    int more = next != UINT64_MAX;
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
    free(keys);
    free(extras);
    return 1;
}

static int emit_funcs_query(Buf *out, uint64_t cursor, uint64_t limit, const uint8_t *name, size_t name_len)
{
    if (limit == 0 || limit > AN_MAX_PAGE)
        return AN_ERR_ARGS;
    if (emit_funcs_query_fast(out, cursor, limit, name, name_len))
        return AN_OK;
    ensure_funcs_loaded();
    buf_lit(out, "{\"schema_version\":1,\"items\":[");
    size_t i = 0;
    if (cursor) {
        size_t lo = 0, hi = G.nfuncs;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (G.funcs[mid].addr < cursor) lo = mid + 1; else hi = mid;
        }
        i = lo;
    }
    uint64_t rows = 0;
    while (i < G.nfuncs) {
        const RexFunc *f = &G.funcs[i];
        if (name_len > 0) {
            if (!(f->name && f->name_len == name_len && memcmp(f->name, name, name_len) == 0)) {
                i++;
                continue;
            }
        }
        if (rows == limit)
            break;
        if (rows) buf_ch(out, ',');
        buf_ch(out, '{');
        int ff = 1;
        buf_hex_field(out, "addr", f->addr, &ff);
        uint64_t end = f->end;
        if (end) {
            buf_hex_field(out, "end", end, &ff);
            buf_hex_field(out, "size", end - f->addr, &ff);
        }
        buf_key(out, "name", &ff);
        emit_func_name(out, f);
        buf_bool_field(out, "symbol", f->name != NULL && f->name_len > 0, &ff);
        emit_sources(out, f->source, &ff);
        if (f->sym_type) buf_dec_field(out, "symbol_type", f->sym_type, &ff);
        buf_ch(out, '}');
        rows++;
        i++;
    }
    size_t next = i;
    while (name_len > 0 && next < G.nfuncs) {
        const RexFunc *f = &G.funcs[next];
        if (f->name && f->name_len == name_len && memcmp(f->name, name, name_len) == 0)
            break;
        next++;
    }
    int more = next < G.nfuncs;
    buf_lit(out, "],\"stop_reason\":");
    buf_ch(out, '"');
    buf_lit(out, more ? "page_limit" : "end");
    buf_ch(out, '"');
    if (more) {
        buf_lit(out, ",\"next_cursor\":\"");
        buf_hex(out, G.funcs[next].addr);
        buf_ch(out, '"');
    }
    buf_ch(out, '}');
    return AN_OK;
}

static int emit_func_query(Buf *out, uint64_t va, int full_cfg)
{
    RexFunc fcopy;
    if (!fast_resolve_func(va, &fcopy, 1))
        return AN_ERR_NOT_FOUND;
    uint64_t start = fcopy.addr;
    uint64_t end = fcopy.end;
    CFG cfg;
    if (!cfg_parse(start, end, &cfg)) {
        cfg_free(&cfg);
        return AN_ERR_NOT_FOUND;
    }
    if (fcopy.end == 0) fcopy.end = cfg.computed_end;
    if (full_cfg) {
        emit_cfg_json(out, &fcopy, &cfg);
    } else {
        buf_ch(out, '{');
        int first = 1;
        buf_dec_field(out, "schema_version", 1, &first);
        buf_hex_field(out, "addr", fcopy.addr, &first);
        uint64_t fend = cfg.computed_end > fcopy.end ? cfg.computed_end : fcopy.end;
        if (fend) {
            buf_hex_field(out, "end", fend, &first);
            buf_hex_field(out, "size", fend - fcopy.addr, &first);
        }
        buf_key(out, "name", &first);
        emit_func_name(out, &fcopy);
        buf_bool_field(out, "symbol", fcopy.name != NULL && fcopy.name_len > 0, &first);
        emit_sources(out, fcopy.source, &first);
        buf_dec_field(out, "blocks", cfg.nblocks, &first);
        buf_dec_field(out, "instructions", cfg.ninsns, &first);
        buf_dec_field(out, "bytes", cfg.bytes_decoded, &first);
        uint64_t edge_count = 0;
        for (size_t i = 0; i < cfg.nblocks; ++i)
            edge_count += cfg.blocks[i].succ_count;
        for (size_t i = 0; i < cfg.njtables; ++i)
            edge_count += cfg.jtables[i].count;
        buf_dec_field(out, "edges", edge_count, &first);
        buf_dec_field(out, "calls", cfg.ncalls, &first);
        buf_dec_field(out, "jump_tables", cfg.njtables, &first);
        buf_key(out, "call_targets", &first);
        emit_calls(out, &cfg);
        buf_key(out, "stop_reason", &first);
        buf_json_cstr(out, cfg.stop_reason, strlen(cfg.stop_reason));
        buf_bool_field(out, "indirect_calls", cfg.has_indirect_call, &first);
        buf_bool_field(out, "unresolved_jumps", cfg.has_unresolved_jump, &first);
        buf_ch(out, '}');
    }
    cfg_free(&cfg);
    return AN_OK;
}

typedef struct {
    uint64_t addr;
    int depth;
    const uint8_t *name;
    size_t name_len;
    uint8_t has_symbol;
    uint8_t import;
    uint8_t resolved;
} GraphNode;

typedef struct {
    uint64_t from;
    uint64_t to;
    uint64_t site;
    uint8_t has_target;
    uint8_t tail;
    uint8_t import;
    const uint8_t *name;
    size_t name_len;
} GraphEdge;

static int emit_callgraph_query(Buf *out, uint64_t start_va, uint64_t depth, uint64_t limit)
{
    if (depth == 0) depth = 1;
    if (depth > AN_MAX_CALLGRAPH_DEPTH) depth = AN_MAX_CALLGRAPH_DEPTH;
    if (limit == 0) limit = 256;
    if (limit > 2048) limit = 2048;
    RexFunc rootf;
    if (!fast_resolve_func(start_va, &rootf, 1))
        return AN_ERR_NOT_FOUND;
    uint64_t root_va = rootf.addr;
    GraphNode nodes[2048];
    GraphEdge edges[8192];
    size_t nnodes = 0, nedges = 0;
    int truncated = 0;
    memset(&nodes[0], 0, sizeof nodes[0]);
    nodes[0].addr = root_va;
    nodes[0].depth = 0;
    nodes[0].name = rootf.name;
    nodes[0].name_len = rootf.name_len;
    nodes[0].has_symbol = rootf.name != NULL && rootf.name_len > 0;
    nodes[0].import = (rootf.source & FUNC_SRC_PLT) != 0;
    nodes[0].resolved = 1;
    nnodes = 1;
    for (size_t i = 0; i < nnodes; ++i) {
        GraphNode node = nodes[i];
        if (node.import || node.depth >= (int)depth)
            continue;
        RexFunc fcopy;
        if (!fast_resolve_func(node.addr, &fcopy, 1))
            continue;
        CFG cfg;
        if (!cfg_parse(fcopy.addr, fcopy.end, &cfg)) {
            cfg_free(&cfg);
            continue;
        }
        for (size_t ci = 0; ci < cfg.ncalls; ++ci) {
            const RCall *c = &cfg.calls[ci];
            if (nedges >= sizeof edges / sizeof edges[0]) {
                truncated = 1;
                break;
            }
            GraphEdge e;
            memset(&e, 0, sizeof e);
            e.from = node.addr;
            e.site = c->site;
            e.tail = c->tail;
            if (c->direct && c->target) {
                e.has_target = 1;
                e.to = c->target;
                int found = -1;
                for (size_t ni = 0; ni < nnodes; ++ni) {
                    if (nodes[ni].addr == e.to && !nodes[ni].import) { found = (int)ni; break; }
                }
                if (found < 0) {
                    if (nnodes >= limit || nnodes >= 2048) {
                        truncated = 1;
                    } else {
                        GraphNode *nn = &nodes[nnodes++];
                        memset(nn, 0, sizeof *nn);
                        nn->addr = e.to;
                        nn->depth = node.depth + 1;
                    }
                }
            } else if (c->import && c->name) {
                e.has_target = 1;
                e.to = c->target;
                e.import = 1;
                e.name = c->name;
                e.name_len = c->name_len;
                int found = -1;
                for (size_t ni = 0; ni < nnodes; ++ni) {
                    if (nodes[ni].addr == e.to && nodes[ni].import) { found = (int)ni; break; }
                }
                if (found < 0) {
                    if (nnodes >= limit || nnodes >= 2048) {
                        truncated = 1;
                    } else {
                        GraphNode *nn = &nodes[nnodes++];
                        memset(nn, 0, sizeof *nn);
                        nn->addr = e.to;
                        nn->depth = node.depth + 1;
                        nn->name = c->name;
                        nn->name_len = c->name_len;
                        nn->has_symbol = 1;
                        nn->import = 1;
                        nn->resolved = 1;
                    }
                }
            }
            edges[nedges++] = e;
        }
        cfg_free(&cfg);
    }
    buf_ch(out, '{');
    int first = 1;
    buf_dec_field(out, "schema_version", 1, &first);
    buf_hex_field(out, "root", root_va, &first);
    buf_dec_field(out, "depth", depth, &first);
    buf_key(out, "nodes", &first);
    buf_ch(out, '[');
    for (size_t i = 0; i < nnodes; ++i) {
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int nf = 1;
        buf_hex_field(out, "addr", nodes[i].addr, &nf);
        buf_dec_field(out, "depth", (uint64_t)nodes[i].depth, &nf);
        if (nodes[i].import) {
            buf_key(out, "name", &nf);
            if (nodes[i].name && nodes[i].name_len)
                buf_json_str(out, nodes[i].name, nodes[i].name_len);
            else
                buf_lit(out, "\"\"");
            buf_bool_field(out, "symbol", nodes[i].has_symbol, &nf);
            buf_bool_field(out, "import", 1, &nf);
        } else {
            RexFunc nf_func;
            if (fast_resolve_func(nodes[i].addr, &nf_func, 1)) {
                buf_key(out, "name", &nf);
                emit_func_name(out, &nf_func);
                buf_bool_field(out, "symbol", nf_func.name != NULL && nf_func.name_len > 0, &nf);
                if (nf_func.source & FUNC_SRC_PLT)
                    buf_bool_field(out, "import", 1, &nf);
            } else {
                buf_key(out, "name", &nf);
                RexFunc synthetic = { .addr = nodes[i].addr };
                emit_func_name(out, &synthetic);
                buf_bool_field(out, "symbol", 0, &nf);
            }
        }
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_key(out, "edges", &first);
    buf_ch(out, '[');
    for (size_t i = 0; i < nedges; ++i) {
        const GraphEdge *e = &edges[i];
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int ef = 1;
        buf_hex_field(out, "from", e->from, &ef);
        if (e->has_target) buf_hex_field(out, "to", e->to, &ef);
        buf_hex_field(out, "site", e->site, &ef);
        buf_key(out, "kind", &ef);
        if (e->import) {
            buf_json_cstr(out, e->tail ? "tail_import_call" : "import_call",
                          e->tail ? 16 : 11);
            if (e->name) {
                buf_key(out, "name", &ef);
                buf_json_str(out, e->name, e->name_len);
            }
        } else if (!e->has_target) {
            buf_json_cstr(out, "indirect", 8);
        } else if (e->tail) {
            buf_json_cstr(out, "tail_call", 9);
        } else {
            buf_json_cstr(out, "call", 4);
        }
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_bool_field(out, "truncated", truncated, &first);
    buf_ch(out, '}');
    return AN_OK;
}

/* Indexed references (linear sweep + function attribution)                  */

static int ref_kind_for_insn(const cs_insn *insn, uint64_t target, uint8_t *kind)
{
    if (!insn->detail)
        return 0;
    const cs_x86 *x = &insn->detail->x86;
    for (uint8_t i = 0; i < x->op_count; ++i) {
        const cs_x86_op *op = &x->operands[i];
        if (op->type == X86_OP_MEM) {
            if (op->mem.base == X86_REG_RIP &&
                (uint64_t)(insn->address + insn->size + (uint64_t)op->mem.disp) == target) {
                *kind = 1; /* rip_relative */
                return 1;
            }
            if (op->mem.base == X86_REG_INVALID && op->mem.index == X86_REG_INVALID &&
                (uint64_t)op->mem.disp == target) {
                *kind = 3; /* absolute_memory */
                return 1;
            }
        } else if (op->type == X86_OP_IMM && (uint64_t)op->imm == target) {
            *kind = 2; /* immediate/branch */
            return 1;
        }
    }
    return 0;
}

static const RexSec *section_for_va(uint64_t va)
{
    load_sections();
    if (!G.secs)
        return NULL;
    for (size_t i = 0; i < G.shnum; ++i) {
        const RexSec *s = &G.secs[i];
        if (s->flags & 2) {
            if (va >= s->addr && va - s->addr < s->size)
                return s;
        }
    }
    return NULL;
}

typedef struct {
    int rows;
    int limit;
    int truncated;
    int scan_limited;
    int nseen;
    uint64_t seen[512];
} DataRefState;

static int emit_data_ref_row(Buf *out, DataRefState *st, uint64_t from,
                             const char *kind,
                             const uint8_t *symbol, size_t symbol_len,
                             const RexSec *relsec, const RexSec *srcsec,
                             const RexSec *targetsec)
{
    if (st->rows >= st->limit) {
        st->truncated = 1;
        return 0;
    }
    for (int i = 0; i < st->nseen; ++i) {
        if (st->seen[i] == from)
            return 0;
    }
    if (st->rows) buf_ch(out, ',');
    buf_ch(out, '{');
    int f = 1;
    buf_hex_field(out, "from", from, &f);
    buf_key(out, "kind", &f);
    buf_json_cstr(out, kind, strlen(kind));
    if (symbol && symbol_len)
        buf_str_field(out, "symbol", symbol, symbol_len, &f);
    if (relsec && relsec->name_len)
        buf_str_field(out, "relocation_section", relsec->name, relsec->name_len, &f);
    if (srcsec && srcsec->name_len)
        buf_str_field(out, "source_section", srcsec->name, srcsec->name_len, &f);
    if (targetsec && targetsec->name_len)
        buf_str_field(out, "target_section", targetsec->name, targetsec->name_len, &f);
    buf_ch(out, '}');
    if (st->nseen < (int)(sizeof st->seen / sizeof st->seen[0]))
        st->seen[st->nseen++] = from;
    st->rows++;
    return 1;
}

/* References from data are relocation metadata (RELA/REL/RELR) plus direct
   absolute pointer values stored in allocated non-executable sections. */
static int emit_data_refs(Buf *out, uint64_t target, int limit)
{
    load_sections();
    DataRefState st;
    memset(&st, 0, sizeof st);
    st.limit = limit;
    buf_ch(out, '[');
    const RexSec *targetsec = section_for_va(target);
    if (G.sec_valid && G.secs) {
        for (size_t si = 0; si < G.shnum && !st.truncated; ++si) {
            const RexSec *rs = &G.secs[si];
            if (rs->type == 4 || rs->type == 9) {
                int rela = rs->type == 4;
                uint64_t esz = rela ? 24 : 16;
                if (rs->off > G.size || rs->size > G.size - rs->off)
                    continue;
                if ((rs->entsize != 0 && rs->entsize != esz) || rs->size % esz)
                    continue;
                const RexSec *symsec = NULL;
                const uint8_t *strtab = NULL;
                uint64_t strsz = 0, nsyms = 0;
                symtab_for_reloc(rs, &symsec, &strtab, &strsz, &nsyms);
                const RexSec *rel_targetsec = section_by_index(rs->info);
                uint64_t n = rs->size / esz;
                for (uint64_t j = 0; j < n && !st.truncated; ++j) {
                    const uint8_t *p = G.map + rs->off + j * esz;
                    uint64_t roff = rex_rd64(p);
                    uint64_t info = rex_rd64(p + 8);
                    uint32_t rtype = (uint32_t)(info & 0xffffffffu);
                    int64_t addend = rela ? (int64_t)rex_rd64(p + 16) : 0;
                    if (!rela) {
                        uint64_t voff = 0, avail = 0;
                        if (va_to_file(roff, &voff, &avail) && avail >= 8)
                            addend = (int64_t)rex_rd64(G.map + voff);
                    }
                    if ((rtype == 8 || rtype == 37) && (uint64_t)addend == target) {
                        emit_data_ref_row(out, &st, roff, "relative_relocation",
                                          NULL, 0, rs, NULL, rel_targetsec);
                        continue;
                    }
                    uint32_t symidx = (uint32_t)(info >> 32);
                    RexSym sym;
                    if (symsec && symidx != 0
                        && symbol_at(G.map + symsec->off, nsyms, symidx, &sym)
                        && sym.value == target) {
                        const uint8_t *nm = NULL;
                        size_t nl = 0;
                        str_at(strtab, (size_t)strsz, sym.name_off, &nm, &nl);
                        emit_data_ref_row(out, &st, roff, "symbol_relocation",
                                          nm, nl, rs, NULL, rel_targetsec);
                    }
                }
            } else if (rs->type == 19 && rs->off <= G.size
                       && rs->size <= G.size - rs->off) {
                /* SHT_RELR: even entries give a base address; odd entries are
                   63-bit bitmaps over following 8-byte slots. */
                uint64_t n = rs->size / 8;
                uint64_t loc = 0;
                int have_base = 0;
                for (uint64_t j = 0; j < n && !st.truncated; ++j) {
                    uint64_t e = rex_rd64(G.map + rs->off + j * 8);
                    if (!(e & 1)) {
                        loc = e;
                        have_base = 1;
                        uint64_t foff = 0, avail = 0;
                        if (va_to_file(loc, &foff, &avail) && avail >= 8
                            && rex_rd64(G.map + foff) == target) {
                            emit_data_ref_row(out, &st, loc, "relative_relocation",
                                              NULL, 0, rs, NULL, targetsec);
                        }
                        loc += 8;
                    } else if (have_base) {
                        for (unsigned bit = 1; bit < 64 && !st.truncated; ++bit) {
                            if (e & (1ull << bit)) {
                                uint64_t where = loc + (uint64_t)(bit - 1) * 8;
                                uint64_t foff = 0, avail = 0;
                                if (va_to_file(where, &foff, &avail) && avail >= 8
                                    && rex_rd64(G.map + foff) == target) {
                                    emit_data_ref_row(out, &st, where,
                                                      "relative_relocation",
                                                      NULL, 0, rs, NULL, targetsec);
                                }
                            }
                        }
                        loc += 63 * 8;
                    }
                }
            }
        }
    }
    if (!st.truncated && target != 0) {
        uint64_t budget = 64ull * 1024 * 1024;
        for (size_t si = 0; si < G.shnum && !st.truncated; ++si) {
            const RexSec *sc = &G.secs[si];
            if (!(sc->flags & 2) || (sc->flags & 4) || sc->type == 8)
                continue;
            if (sc->size < 8 || sc->off > G.size || sc->size > G.size - sc->off)
                continue;
            if (budget < 8) {
                st.scan_limited = 1;
                break;
            }
            uint64_t len = sc->size;
            if (len > budget) {
                len = budget & ~7ull;
                st.scan_limited = 1;
            }
            uint64_t off = sc->off, va = sc->addr;
            while (len >= 8 && (va & 7)) {
                va++;
                off++;
                len--;
            }
            for (uint64_t p = 0; p + 8 <= len; p += 8) {
                uint64_t val = rex_rd64(G.map + off + p);
                if (val != target)
                    continue;
                if (!emit_data_ref_row(out, &st, va + p, "pointer", NULL, 0,
                                       NULL, sc, targetsec))
                    break;
            }
            budget -= sc->size < budget ? sc->size : budget;
        }
    }
    buf_ch(out, ']');
    if (st.truncated)
        buf_lit(out, ",\"data_refs_truncated\":true");
    if (st.scan_limited)
        buf_lit(out, ",\"data_scan_limited\":true");
    return st.rows;
}

static int emit_refs_query(Buf *out, uint64_t target, uint64_t cursor, uint64_t limit)
{
    if (limit == 0 || limit > AN_MAX_XREFS)
        return AN_ERR_ARGS;
    if (!cfg_ensure_handle())
        return AN_ERR_OOM;
    load_phdrs();
    buf_lit(out, "{\"schema_version\":1,\"target\":\"");
    buf_hex(out, target);
    buf_lit(out, "\",");
    const RexSec *ts = section_for_va(target);
    if (ts) {
        buf_lit(out, "\"section\":");
        buf_json_str(out, ts->name, ts->name_len);
        buf_lit(out, ",");
    }
    const uint8_t *tnm = NULL;
    size_t tnl = 0;
    if (find_name_for_target(target, &tnm, &tnl)) {
        buf_lit(out, "\"symbol\":");
        buf_json_str(out, tnm, tnl);
        buf_lit(out, ",");
    }
    buf_lit(out, "\"items\":[");
    uint64_t rows = 0;
    uint64_t next_cursor = 0;
    int has_next = 0;
    uint64_t global_va_limit = cursor;
    if (G.ph_valid) {
        for (uint32_t pi = 0; pi < G.phnum && !has_next; ++pi) {
            const RexPhdr *p = &G.phdrs[pi];
            if (p->type != 1 || !(p->flags & 1) || p->filesz == 0)
                continue;
            if (p->off > G.size || p->filesz > G.size - p->off)
                continue;
            const uint8_t *ptr = G.map + p->off;
            size_t left = (size_t)p->filesz;
            uint64_t va = p->vaddr;
            while (left > 0) {
                uint64_t insn_va = va;
                const uint8_t *before = ptr;
                uint64_t addr = va;
                if (!cs_disasm_iter(G.cfg_handle, &ptr, &left, &addr, G.cfg_insn)) {
                    if (cs_errno(G.cfg_handle) != CS_ERR_OK)
                        cfg_reset_handle();
                    break;
                }
                (void)before;
                va = addr;
                if (insn_va < global_va_limit) {
                    /* cursor skips earlier addresses on continuation */
                    continue;
                }
                uint8_t kind = 0;
                if (ref_kind_for_insn(G.cfg_insn, target, &kind)) {
                    if (rows >= limit) {
                        has_next = 1;
                        next_cursor = insn_va;
                        break;
                    }
                    if (rows) buf_ch(out, ',');
                    buf_ch(out, '{');
                    int rf = 1;
                    buf_hex_field(out, "from", insn_va, &rf);
                    uint64_t foff = 0, avail = 0;
                    if (va_to_file(insn_va, &foff, &avail))
                        buf_hex_field(out, "file_offset", foff, &rf);
                    const char *mn_end = memchr(G.cfg_insn->mnemonic, 0, sizeof G.cfg_insn->mnemonic);
                    const char *op_end = memchr(G.cfg_insn->op_str, 0, sizeof G.cfg_insn->op_str);
                    size_t mn_len = mn_end ? (size_t)(mn_end - G.cfg_insn->mnemonic) : 0;
                    size_t op_len = op_end ? (size_t)(op_end - G.cfg_insn->op_str) : 0;
                    buf_key(out, "mnemonic", &rf);
                    buf_json_str(out, (const uint8_t *)G.cfg_insn->mnemonic, mn_len);
                    buf_key(out, "operands", &rf);
                    buf_json_str(out, (const uint8_t *)G.cfg_insn->op_str, op_len);
                    buf_key(out, "kind", &rf);
                    const char *kn = kind == 1 ? "rip_relative" : kind == 2 ? "immediate" : "absolute_memory";
                    buf_json_cstr(out, kn, strlen(kn));
                    RexFunc ff;
                    if (fast_resolve_func(insn_va, &ff, 0)) {
                        buf_hex_field(out, "function", ff.addr, &rf);
                        buf_key(out, "function_name", &rf);
                        emit_func_name(out, &ff);
                    }
                    buf_ch(out, '}');
                    rows++;
                }
            }
        }
    }
    buf_lit(out, "],\"data_refs\":");
    emit_data_refs(out, target, 512);
    buf_lit(out, ",\"stop_reason\":");
    buf_ch(out, '"');
    buf_lit(out, has_next ? "page_limit" : "end");
    buf_ch(out, '"');
    if (has_next) {
        buf_lit(out, ",\"next_cursor\":\"");
        buf_hex(out, next_cursor);
        buf_ch(out, '"');
    }
    buf_ch(out, '}');
    return AN_OK;
}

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
    return AN_ERR_UNMAPPED;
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
    const RexSec *sec = section_for_va(mode == 1 ? 0 : addr);
    (void)sec;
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
    buf_reserve(out, (size_t)n + 2);
    if (!out->failed) {
        for (uint64_t i = 0; i < n; ++i) {
            uint8_t b = G.map[off + i];
            out->data[out->len++] = (b >= 32 && b <= 126) ? b : '.';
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
            for (size_t si = 0; si < G.shnum && !more; ++si) {
                const RexSec *ss = &G.secs[si];
                if (ss->type != 2 && ss->type != 11)
                    continue;
                if (ss->entsize != 24 || ss->off > G.size || ss->size > G.size - ss->off)
                    continue;
                const RexSec *strsec = section_by_index(ss->link);
                if (!strsec || strsec->type != 3 || strsec->off > G.size
                    || strsec->size > G.size - strsec->off)
                    continue;
                uint64_t count = ss->size / 24;
                const uint8_t *tab = G.map + ss->off;
                const char *table = ss->type == 11 ? "dynsym" : "symtab";
                for (uint64_t i = 0; i < count; ++i, ++global) {
                    if (global < cursor)
                        continue;
                    const uint8_t *p = tab + i * 24;
                    uint32_t noff = rex_rd32(p);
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
                    buf_hex_field(out, "value", rex_rd64(p + 8), &f);
                    buf_hex_field(out, "size", rex_rd64(p + 16), &f);
                    buf_dec_field(out, "binding", p[4] >> 4, &f);
                    buf_dec_field(out, "symbol_type", p[4] & 15, &f);
                    buf_dec_field(out, "section", rex_rd16(p + 6), &f);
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

typedef struct {
    const uint8_t *name;
    size_t name_len;
    const uint8_t *dir;
    size_t dir_len;
} DLineFile;

typedef struct {
    const uint8_t *str;
    size_t len;
    uint64_t val;
    int is_str;
} DFormValue;

static int dwarf_read_cstr(const uint8_t **pp, const uint8_t *end,
                           const uint8_t **s, size_t *n)
{
    const uint8_t *p = *pp;
    const uint8_t *nul = memchr(p, 0, (size_t)(end - p));
    if (!nul)
        return 0;
    *s = p;
    *n = (size_t)(nul - p);
    *pp = nul + 1;
    return 1;
}

static int dwarf_read_form(const uint8_t **pp, const uint8_t *end, uint16_t form,
                           unsigned offset_size, const uint8_t *strsec, size_t strsz,
                           const uint8_t *linesec, size_t linesz, DFormValue *out)
{
    memset(out, 0, sizeof *out);
    const uint8_t *p = *pp;
    uint64_t off = 0;
    switch (form) {
    case 0x08: { /* DW_FORM_string */
        const uint8_t *s = NULL; size_t n = 0;
        if (!dwarf_read_cstr(&p, end, &s, &n)) return 0;
        out->is_str = 1; out->str = s; out->len = n;
        break;
    }
    case 0x0e: /* DW_FORM_strp */
    case 0x1f: /* DW_FORM_line_strp */
        if (p + offset_size > end) return 0;
        off = offset_size == 8 ? rex_rd64(p) : rex_rd32(p);
        p += offset_size;
        {
            const uint8_t *base = form == 0x1f ? linesec : strsec;
            size_t sz = form == 0x1f ? linesz : strsz;
            if (!base || off >= sz) return 0;
            const uint8_t *nul = memchr(base + off, 0, sz - (size_t)off);
            size_t n = nul ? (size_t)(nul - (base + off)) : sz - (size_t)off;
            out->is_str = 1;
            out->str = base + off;
            out->len = n;
        }
        break;
    case 0x0b: /* data1 */
    case 0x0c: /* flag */
        if (p + 1 > end) return 0;
        out->val = *p++;
        break;
    case 0x05: /* data2 */
        if (p + 2 > end) return 0;
        out->val = rex_rd16(p); p += 2; break;
    case 0x06: /* data4 */
        if (p + 4 > end) return 0;
        out->val = rex_rd32(p); p += 4; break;
    case 0x07: /* data8 */
        if (p + 8 > end) return 0;
        out->val = rex_rd64(p); p += 8; break;
    case 0x0d: { /* sdata */
        int64_t sv = 0;
        if (!read_sleb(&p, end, &sv)) return 0;
        out->val = (uint64_t)sv;
        break;
    }
    case 0x0f: /* udata */
        if (!read_uleb(&p, end, &out->val)) return 0;
        break;
    case 0x17: /* sec_offset */
        if (p + offset_size > end) return 0;
        out->val = offset_size == 8 ? rex_rd64(p) : rex_rd32(p);
        p += offset_size;
        break;
    case 0x18: { /* exprloc */
        uint64_t n = 0;
        if (!read_uleb(&p, end, &n) || n > (uint64_t)(end - p)) return 0;
        p += n;
        break;
    }
    case 0x19: /* flag_present */
        out->val = 1;
        break;
    case 0x1e: /* data16 */
        if (p + 16 > end) return 0;
        p += 16;
        break;
    case 0x21: /* implicit_const */
        if (!read_uleb(&p, end, &out->val)) return 0;
        break;
    default:
        return 0;
    }
    *pp = p;
    return 1;
}

static int line_row_compare(const void *a, const void *b)
{
    const RexLineRow *ra = a, *rb = b;
    if (ra->addr < rb->addr) return -1;
    if (ra->addr > rb->addr) return 1;
    if (ra->order < rb->order) return -1;
    if (ra->order > rb->order) return 1;
    return 0;
}

static void line_row_push(RexLineRow r)
{
    if (G.nlines >= 2000000)
        return;
    if (G.nlines == G.caplines) {
        size_t nc = G.caplines ? G.caplines * 2 : 256;
        RexLineRow *next = realloc(G.lines, nc * sizeof *next);
        if (!next)
            return;
        G.lines = next;
        G.caplines = nc;
    }
    G.lines[G.nlines++] = r;
}

static void dwarf_parse_line_unit(const uint8_t *unit, const uint8_t *end,
                                  const uint8_t *strsec, size_t strsz,
                                  const uint8_t *linesec, size_t linesz,
                                  uint64_t *order_out)
{
    const uint8_t *p = unit;
    if (p + 4 > end)
        return;
    uint64_t len = rex_rd32(p);
    p += 4;
    unsigned offset_size = 4;
    if (len == 0xffffffffu) {
        if (p + 8 > end) return;
        len = rex_rd64(p);
        p += 8;
        offset_size = 8;
    }
    if (len == 0 || len > (uint64_t)(end - p))
        return;
    const uint8_t *unit_end = p + len;
    if (p + 2 > unit_end)
        return;
    uint16_t version = rex_rd16(p);
    p += 2;
    if (version < 2 || version > 5)
        return;
    uint8_t address_size = 8;
    if (version >= 5) {
        if (p + 2 > unit_end) return;
        address_size = *p++;
        p++; /* segment_selector_size */
    }
    if (p + offset_size > unit_end) return;
    uint64_t header_len = offset_size == 8 ? rex_rd64(p) : rex_rd32(p);
    p += offset_size;
    const uint8_t *header_end = p + header_len;
    if (header_end > unit_end || p + 6 > header_end)
        return;
    uint8_t min_inst = *p++;
    uint8_t max_ops = version >= 4 ? *p++ : 1;
    uint8_t default_is_stmt = *p++;
    int8_t line_base = (int8_t)*p++;
    uint8_t line_range = *p++;
    if (line_range == 0)
        return;
    uint8_t opcode_base = *p++;
    if (opcode_base == 0 || p + (uint64_t)(opcode_base - 1) > header_end)
        return;
    const uint8_t *std_lens = p;
    p += opcode_base - 1;

    DLineFile *dirs = NULL;
    size_t ndirs = 0;
    DLineFile *files = NULL;
    size_t nfiles = 0;
    int files_one_based = version < 5;
    if (version >= 5) {
        if (p >= header_end) goto cleanup;
        uint8_t dir_fmt_n = *p++;
        uint64_t dir_fmt[16][2];
        if (dir_fmt_n > 16) goto cleanup;
        for (unsigned i = 0; i < dir_fmt_n; ++i) {
            if (!read_uleb(&p, header_end, &dir_fmt[i][0])
                || !read_uleb(&p, header_end, &dir_fmt[i][1]))
                goto cleanup;
        }
        uint64_t dir_count = 0;
        if (!read_uleb(&p, header_end, &dir_count) || dir_count > 65536)
            goto cleanup;
        ndirs = (size_t)dir_count;
        dirs = calloc(ndirs ? ndirs : 1, sizeof *dirs);
        if (!dirs) goto cleanup;
        for (uint64_t i = 0; i < dir_count; ++i) {
            for (unsigned k = 0; k < dir_fmt_n; ++k) {
                DFormValue fv;
                if (!dwarf_read_form(&p, header_end, (uint16_t)dir_fmt[k][1],
                                     offset_size, strsec, strsz, linesec, linesz, &fv))
                    goto cleanup;
                if (dir_fmt[k][0] == 1 && fv.is_str) {
                    dirs[i].name = fv.str;
                    dirs[i].name_len = fv.len;
                }
            }
        }
        if (p >= header_end) goto cleanup;
        uint8_t file_fmt_n = *p++;
        uint64_t file_fmt[16][2];
        if (file_fmt_n > 16) goto cleanup;
        for (unsigned i = 0; i < file_fmt_n; ++i) {
            if (!read_uleb(&p, header_end, &file_fmt[i][0])
                || !read_uleb(&p, header_end, &file_fmt[i][1]))
                goto cleanup;
        }
        uint64_t file_count = 0;
        if (!read_uleb(&p, header_end, &file_count) || file_count > 65536)
            goto cleanup;
        nfiles = (size_t)file_count + 1; /* keep index 0 unused for uniform lookup */
        files = calloc(nfiles, sizeof *files);
        if (!files) goto cleanup;
        for (uint64_t i = 0; i < file_count; ++i) {
            const uint8_t *fname = NULL;
            size_t fname_len = 0;
            uint64_t dir_idx = 0;
            for (unsigned k = 0; k < file_fmt_n; ++k) {
                DFormValue fv;
                if (!dwarf_read_form(&p, header_end, (uint16_t)file_fmt[k][1],
                                     offset_size, strsec, strsz, linesec, linesz, &fv))
                    goto cleanup;
                if (file_fmt[k][0] == 1 && fv.is_str) {
                    fname = fv.str;
                    fname_len = fv.len;
                } else if (file_fmt[k][0] == 2) {
                    dir_idx = fv.val;
                }
            }
            /* v5 file indices are 0-based in the table; store at i+1 and
               resolve 0-based indices through the bias below. */
            DLineFile *f = &files[i + 1];
            f->name = fname;
            f->name_len = fname_len;
            if (dir_idx < ndirs) {
                f->dir = dirs[dir_idx].name;
                f->dir_len = dirs[dir_idx].name_len;
            }
        }
        files_one_based = 0;
    } else {
        /* v2-v4: NUL-terminated directory list, then file entries. */
        const uint8_t *s = NULL;
        size_t n = 0;
        p = std_lens + (opcode_base - 1);
        ndirs = 1; /* index 0 unused */
        dirs = calloc(1, sizeof *dirs);
        if (!dirs) goto cleanup;
        while (p < header_end) {
            if (!dwarf_read_cstr(&p, header_end, &s, &n)) goto cleanup;
            if (n == 0)
                break;
            DLineFile *next = realloc(dirs, (ndirs + 1) * sizeof *next);
            if (!next) goto cleanup;
            dirs = next;
            dirs[ndirs].name = s;
            dirs[ndirs].name_len = n;
            dirs[ndirs].dir = NULL;
            dirs[ndirs].dir_len = 0;
            ndirs++;
        }
        nfiles = 1;
        files = calloc(1, sizeof *files);
        if (!files) goto cleanup;
        while (p < header_end) {
            const uint8_t *fn = NULL; size_t fnl = 0;
            if (!dwarf_read_cstr(&p, header_end, &fn, &fnl)) goto cleanup;
            if (fnl == 0)
                break;
            uint64_t di = 0, mt = 0, sz = 0;
            if (!read_uleb(&p, header_end, &di)
                || !read_uleb(&p, header_end, &mt)
                || !read_uleb(&p, header_end, &sz))
                goto cleanup;
            DLineFile *next = realloc(files, (nfiles + 1) * sizeof *next);
            if (!next) goto cleanup;
            files = next;
            DLineFile *f = &files[nfiles];
            memset(f, 0, sizeof *f);
            f->name = fn;
            f->name_len = fnl;
            if (di < ndirs) {
                f->dir = dirs[di].name;
                f->dir_len = dirs[di].name_len;
            }
            nfiles++;
        }
        files_one_based = 1;
    }
    if (p > header_end)
        goto cleanup;
    {
        const uint8_t *prog = header_end;
        if (prog >= unit_end)
            goto cleanup;
        uint64_t address = 0;
        uint64_t op_index = 0;
        uint64_t file = 1;
        int64_t line = 1;
        uint64_t column = 0;
        int is_stmt = default_is_stmt;
        int end_sequence = 0;
        const uint8_t *q = prog;
        while (q < unit_end) {
            uint8_t op = *q++;
            if (op == 0) {
                uint64_t ext_len = 0;
                if (!read_uleb(&q, unit_end, &ext_len) || ext_len == 0
                    || ext_len > (uint64_t)(unit_end - q))
                    break;
                const uint8_t *ext_end = q + ext_len;
                uint8_t sub = *q++;
                if (sub == 1) { /* DW_LNE_end_sequence */
                    RexLineRow r;
                    memset(&r, 0, sizeof r);
                    r.addr = address;
                    r.order = (*order_out)++;
                    r.line = line > 0 ? (uint32_t)line : 0;
                    r.column = (uint16_t)(column > 65535 ? 65535 : column);
                    r.is_stmt = (uint8_t)is_stmt;
                    r.end_sequence = 1;
                    line_row_push(r);
                    address = 0;
                    op_index = 0;
                    file = 1;
                    line = 1;
                    column = 0;
                    is_stmt = default_is_stmt;
                    end_sequence = 0;
                } else if (sub == 2) { /* DW_LNE_set_address */
                    if ((size_t)(ext_end - q) >= address_size) {
                        uint64_t v = 0;
                        for (unsigned b = 0; b < address_size && b < 8; ++b)
                            v |= (uint64_t)q[b] << (b * 8);
                        address = v;
                        op_index = 0;
                    }
                } else if (sub == 3 && version < 5) {
                    const uint8_t *ep = q;
                    const uint8_t *fs = NULL; size_t fl = 0;
                    uint64_t di = 0, mt = 0, sz = 0;
                    if (dwarf_read_cstr(&ep, ext_end, &fs, &fl)
                        && read_uleb(&ep, ext_end, &di)
                        && read_uleb(&ep, ext_end, &mt)
                        && read_uleb(&ep, ext_end, &sz)) {
                        DLineFile *next = realloc(files, (nfiles + 1) * sizeof *next);
                        if (next) {
                            files = next;
                            DLineFile *f = &files[nfiles];
                            memset(f, 0, sizeof *f);
                            f->name = fs; f->name_len = fl;
                            if (di < ndirs) { f->dir = dirs[di].name; f->dir_len = dirs[di].name_len; }
                            nfiles++;
                        }
                    }
                } else if (sub == 4 && version >= 4) {
                    const uint8_t *ep = q;
                    uint64_t disc = 0;
                    (void)read_uleb(&ep, ext_end, &disc);
                }
                q = ext_end;
                continue;
            }
            if (op < opcode_base) {
                switch (op) {
                case 1: { /* DW_LNS_copy */
                    RexLineRow r;
                    memset(&r, 0, sizeof r);
                    r.addr = address;
                    r.order = (*order_out)++;
                    const DLineFile *f = NULL;
                    if (files_one_based) {
                        if (file < nfiles) f = &files[file];
                    } else {
                        if (file < nfiles) f = &files[file];
                    }
                    if (f) { r.file = f->name; r.file_len = f->name_len; r.dir = f->dir; r.dir_len = f->dir_len; }
                    r.line = line > 0 ? (uint32_t)line : 0;
                    r.column = (uint16_t)(column > 65535 ? 65535 : column);
                    r.is_stmt = (uint8_t)is_stmt;
                    r.end_sequence = 0;
                    line_row_push(r);
                    end_sequence = 0;
                    break;
                }
                case 2: { /* advance_pc */
                    uint64_t adv = 0;
                    if (!read_uleb(&q, unit_end, &adv)) { q = unit_end; break; }
                    uint64_t total = op_index + adv;
                    address += (uint64_t)min_inst * (max_ops ? total / max_ops : total);
                    op_index = max_ops ? total % max_ops : 0;
                    break;
                }
                case 3: { /* advance_line */
                    int64_t adv = 0;
                    if (!read_sleb(&q, unit_end, &adv)) { q = unit_end; break; }
                    line += adv;
                    break;
                }
                case 4: { /* set_file */
                    uint64_t v = 0;
                    if (!read_uleb(&q, unit_end, &v)) { q = unit_end; break; }
                    file = v + (files_one_based ? 0 : 1);
                    break;
                }
                case 5: { /* set_column */
                    uint64_t v = 0;
                    if (!read_uleb(&q, unit_end, &v)) { q = unit_end; break; }
                    column = v;
                    break;
                }
                case 6: is_stmt = !is_stmt; break;
                case 7: break; /* set_basic_block */
                case 8: { /* const_add_pc */
                    uint64_t adv = (uint64_t)((255 - opcode_base) / line_range);
                    uint64_t total = op_index + adv;
                    address += (uint64_t)min_inst * (max_ops ? total / max_ops : total);
                    op_index = max_ops ? total % max_ops : 0;
                    break;
                }
                case 9: { /* fixed_advance_pc */
                    if (q + 2 > unit_end) { q = unit_end; break; }
                    uint16_t adv = rex_rd16(q);
                    q += 2;
                    address += adv * min_inst;
                    op_index = 0;
                    break;
                }
                case 10: break; /* set_prologue_end */
                case 12: { /* set_isa */
                    uint64_t v = 0;
                    if (!read_uleb(&q, unit_end, &v)) q = unit_end;
                    break;
                }
                default: {
                    unsigned argn = op - 1 < opcode_base - 1 ? std_lens[op - 1] : 0;
                    for (unsigned a = 0; a < argn; ++a) {
                        uint64_t v = 0;
                        if (!read_uleb(&q, unit_end, &v)) { q = unit_end; break; }
                    }
                    break;
                }
                }
                continue;
            }
            /* Special opcode. */
            unsigned adjusted = (unsigned)op - opcode_base;
            unsigned op_advance = adjusted / line_range;
            int line_advance = (int)line_base + (int)(adjusted % line_range);
            uint64_t total = op_index + op_advance;
            address += (uint64_t)min_inst * (max_ops ? total / max_ops : total);
            op_index = max_ops ? total % max_ops : 0;
            line += line_advance;
            RexLineRow r;
            memset(&r, 0, sizeof r);
            r.addr = address;
            r.order = (*order_out)++;
            const DLineFile *f = file < nfiles ? &files[file] : NULL;
            if (f) { r.file = f->name; r.file_len = f->name_len; r.dir = f->dir; r.dir_len = f->dir_len; }
            r.line = line > 0 ? (uint32_t)line : 0;
            r.column = (uint16_t)(column > 65535 ? 65535 : column);
            r.is_stmt = (uint8_t)is_stmt;
            r.end_sequence = 0;
            line_row_push(r);
            end_sequence = 0;
        }
        (void)end_sequence;
    }
cleanup:
    free(dirs);
    free(files);
}

static void ensure_lines_loaded(void)
{
    if (G.lines_loaded)
        return;
    G.lines_loaded = 1;
    G.lines_valid = 0;
    const RexSec *ls = find_section_name(".debug_line");
    if (!ls || ls->size == 0 || ls->off > G.size || ls->size > G.size - ls->off)
        return;
    const RexSec *ss = find_section_name(".debug_str");
    const RexSec *lss = find_section_name(".debug_line_str");
    const uint8_t *strsec = NULL, *linesec = NULL;
    size_t strsz = 0, linesz = 0;
    if (ss && ss->off <= G.size && ss->size <= G.size - ss->off) {
        strsec = G.map + ss->off;
        strsz = ss->size;
    }
    if (lss && lss->off <= G.size && lss->size <= G.size - lss->off) {
        linesec = G.map + lss->off;
        linesz = lss->size;
    }
    const uint8_t *base = G.map + ls->off;
    const uint8_t *end = base + ls->size;
    const uint8_t *p = base;
    uint64_t order = 0;
    while (p + 4 <= end) {
        if (p + 4 > end) break;
        uint32_t l32 = rex_rd32(p);
        uint64_t len = l32;
        uint64_t hdr = 4;
        if (l32 == 0xffffffffu) {
            if (p + 12 > end) break;
            len = rex_rd64(p + 4);
            hdr = 12;
        }
        if (len == 0) break;
        if (len > (uint64_t)(end - p) - hdr) break;
        const uint8_t *unit = p;
        const uint8_t *unit_end = p + hdr + len;
        dwarf_parse_line_unit(unit, unit_end, strsec, strsz, linesec, linesz, &order);
        p = unit_end;
    }
    if (G.nlines) {
        qsort(G.lines, G.nlines, sizeof *G.lines, line_row_compare);
        G.lines_valid = 1;
    }
}

static int emit_line_query(Buf *out, uint64_t va)
{
    ensure_lines_loaded();
    buf_ch(out, '{');
    int first = 1;
    buf_dec_field(out, "schema_version", 1, &first);
    buf_hex_field(out, "va", va, &first);
    if (!G.lines_valid) {
        buf_bool_field(out, "found", 0, &first);
        buf_key(out, "reason", &first);
        buf_json_cstr(out, "no_debug_line", 13);
        buf_ch(out, '}');
        return AN_OK;
    }
    size_t lo = 0, hi = G.nlines;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (G.lines[mid].addr <= va) lo = mid + 1; else hi = mid;
    }
    if (lo == 0 || G.lines[lo - 1].end_sequence) {
        buf_bool_field(out, "found", 0, &first);
        buf_key(out, "reason", &first);
        buf_json_cstr(out, "not_covered", 11);
        buf_ch(out, '}');
        return AN_OK;
    }
    const RexLineRow *r = &G.lines[lo - 1];
    buf_bool_field(out, "found", 1, &first);
    if (r->dir && r->dir_len)
        buf_str_field(out, "directory", r->dir, r->dir_len, &first);
    if (r->file)
        buf_str_field(out, "file", r->file, r->file_len, &first);
    buf_dec_field(out, "line", r->line, &first);
    buf_dec_field(out, "column", r->column, &first);
    buf_bool_field(out, "is_stmt", r->is_stmt, &first);
    buf_ch(out, '}');
    return AN_OK;
}

typedef struct {
    uint64_t name;
    uint64_t form;
    int64_t implicit_const;
} DAbbrevAttr;

typedef struct {
    uint64_t code;
    uint64_t tag;
    uint8_t children;
    DAbbrevAttr *attrs;
    size_t nattrs, capattrs;
} DAbbrev;

typedef struct {
    DAbbrev *items;
    size_t n, cap;
} DAbbrevTable;

typedef struct {
    const uint8_t *unit_start;
    const uint8_t *unit_end;
    const uint8_t *strsec;
    size_t strsz;
    const uint8_t *linesec;
    size_t linesz;
    const uint8_t *stroffsec;
    size_t stroffsz;
    const uint8_t *addrsec;
    size_t addrsz;
    uint64_t cu_off;
    uint64_t debug_info_off;
    uint64_t str_offsets_base;
    uint64_t addr_base;
    unsigned offset_size;
    unsigned addr_size;
    unsigned version;
} DInfoCtx;

typedef struct {
    const uint8_t *str;
    size_t len;
    uint64_t u;
    const uint8_t *block;
    size_t block_len;
    uint64_t ref_off;
    uint8_t is_str;
    uint8_t is_addr;
    uint8_t is_ref;
    uint8_t is_block;
} DInfoValue;

static void dabbrev_free(DAbbrevTable *t)
{
    for (size_t i = 0; i < t->n; ++i)
        free(t->items[i].attrs);
    free(t->items);
    memset(t, 0, sizeof *t);
}

static int dabbrev_parse(uint64_t off, DAbbrevTable *t)
{
    memset(t, 0, sizeof *t);
    const RexSec *sec = find_section_name(".debug_abbrev");
    if (!sec || sec->off > G.size || sec->size > G.size - sec->off || off >= sec->size)
        return 0;
    const uint8_t *p = G.map + sec->off + off;
    const uint8_t *end = G.map + sec->off + sec->size;
    for (;;) {
        uint64_t code = 0, tag = 0;
        if (!read_uleb(&p, end, &code)) break;
        if (code == 0) break;
        if (!read_uleb(&p, end, &tag) || p >= end) break;
        uint8_t children = *p++;
        if (t->n == t->cap) {
            size_t nc = t->cap ? t->cap * 2 : 32;
            DAbbrev *next = realloc(t->items, nc * sizeof *next);
            if (!next) { dabbrev_free(t); return 0; }
            t->items = next;
            t->cap = nc;
        }
        DAbbrev *a = &t->items[t->n++];
        memset(a, 0, sizeof *a);
        a->code = code;
        a->tag = tag;
        a->children = children;
        for (;;) {
            uint64_t an = 0, af = 0;
            if (!read_uleb(&p, end, &an) || !read_uleb(&p, end, &af)) goto fail;
            if (an == 0 && af == 0)
                break;
            int64_t ic = 0;
            if (af == 0x21 && !read_sleb(&p, end, &ic))
                goto fail;
            if (a->nattrs == a->capattrs) {
                size_t nc = a->capattrs ? a->capattrs * 2 : 8;
                DAbbrevAttr *next = realloc(a->attrs, nc * sizeof *next);
                if (!next) goto fail;
                a->attrs = next;
                a->capattrs = nc;
            }
            a->attrs[a->nattrs].name = an;
            a->attrs[a->nattrs].form = af;
            a->attrs[a->nattrs].implicit_const = ic;
            a->nattrs++;
        }
    }
    return t->n > 0;
fail:
    dabbrev_free(t);
    return 0;
}

static const DAbbrev *dabbrev_find(const DAbbrevTable *t, uint64_t code)
{
    for (size_t i = 0; i < t->n; ++i)
        if (t->items[i].code == code)
            return &t->items[i];
    return NULL;
}

static int dinfo_str_at(const uint8_t *base, size_t sz, uint64_t off,
                        const uint8_t **s, size_t *n)
{
    if (!base || off >= sz)
        return 0;
    const uint8_t *p = base + off;
    const uint8_t *nul = memchr(p, 0, sz - (size_t)off);
    size_t len = nul ? (size_t)(nul - p) : sz - (size_t)off;
    *s = p;
    *n = len;
    return 1;
}

static int dinfo_read_strx(const DInfoCtx *ctx, uint64_t idx,
                           const uint8_t **s, size_t *n)
{
    if (!ctx->stroffsec || idx > (1u << 24))
        return 0;
    uint64_t base = ctx->str_offsets_base;
    if (base == 0)
        base = 8; /* DWARF5 .debug_str_offsets header */
    uint64_t at = base + idx * ctx->offset_size;
    if (at + ctx->offset_size > ctx->stroffsz)
        return 0;
    uint64_t off = ctx->offset_size == 8 ? rex_rd64(ctx->stroffsec + at)
                                         : rex_rd32(ctx->stroffsec + at);
    return dinfo_str_at(ctx->strsec, ctx->strsz, off, s, n);
}

static int dinfo_read_addrx(const DInfoCtx *ctx, uint64_t idx, uint64_t *va)
{
    if (!ctx->addrsec || idx > (1u << 24))
        return 0;
    uint64_t base = ctx->addr_base;
    if (base == 0)
        base = 8;
    uint64_t at = base + idx * ctx->addr_size;
    if (at + ctx->addr_size > ctx->addrsz)
        return 0;
    uint64_t v = 0;
    for (unsigned b = 0; b < ctx->addr_size && b < 8; ++b)
        v |= (uint64_t)ctx->addrsec[at + b] << (b * 8);
    *va = v;
    return 1;
}

static int dinfo_read_attr(const DInfoCtx *ctx, const uint8_t **pp, const uint8_t *end,
                           const DAbbrevAttr *spec, DInfoValue *v)
{
    memset(v, 0, sizeof *v);
    const uint8_t *p = *pp;
    uint64_t form = spec->form;
    if (form == 0x16) { /* DW_FORM_indirect */
        if (!read_uleb(&p, end, &form))
            return 0;
    }
    if (form == 0x21) {
        v->u = (uint64_t)spec->implicit_const;
        *pp = p;
        return 1;
    }
    switch (form) {
    case 0x01: { /* addr */
        if (p + ctx->addr_size > end) return 0;
        uint64_t x = 0;
        for (unsigned b = 0; b < ctx->addr_size && b < 8; ++b)
            x |= (uint64_t)p[b] << (b * 8);
        p += ctx->addr_size;
        v->u = x; v->is_addr = 1;
        break;
    }
    case 0x03: { /* block2 */
        if (p + 2 > end) return 0;
        uint64_t n = rex_rd16(p); p += 2;
        if (n > (uint64_t)(end - p)) return 0;
        v->block = p; v->block_len = (size_t)n; v->is_block = 1; p += n;
        break;
    }
    case 0x04: { /* block4 */
        if (p + 4 > end) return 0;
        uint64_t n = rex_rd32(p); p += 4;
        if (n > (uint64_t)(end - p)) return 0;
        v->block = p; v->block_len = (size_t)n; v->is_block = 1; p += n;
        break;
    }
    case 0x09: { /* block */
        uint64_t n = 0;
        if (!read_uleb(&p, end, &n) || n > (uint64_t)(end - p)) return 0;
        v->block = p; v->block_len = (size_t)n; v->is_block = 1; p += n;
        break;
    }
    case 0x0a: { /* block1 */
        if (p >= end) return 0;
        uint64_t n = *p++;
        if (n > (uint64_t)(end - p)) return 0;
        v->block = p; v->block_len = (size_t)n; v->is_block = 1; p += n;
        break;
    }
    case 0x18: { /* exprloc */
        uint64_t n = 0;
        if (!read_uleb(&p, end, &n) || n > (uint64_t)(end - p)) return 0;
        v->block = p; v->block_len = (size_t)n; v->is_block = 1; p += n;
        break;
    }
    case 0x05: if (p + 2 > end) return 0; v->u = rex_rd16(p); p += 2; break;
    case 0x06: if (p + 4 > end) return 0; v->u = rex_rd32(p); p += 4; break;
    case 0x07: if (p + 8 > end) return 0; v->u = rex_rd64(p); p += 8; break;
    case 0x0b: if (p + 1 > end) return 0; v->u = *p++; break;
    case 0x0c: if (p + 1 > end) return 0; v->u = *p++; break;
    case 0x0d: { int64_t sv = 0; if (!read_sleb(&p, end, &sv)) return 0; v->u = (uint64_t)sv; break; }
    case 0x0f: if (!read_uleb(&p, end, &v->u)) return 0; break;
    case 0x08: { /* string */
        const uint8_t *s = NULL; size_t n = 0;
        if (!dwarf_read_cstr(&p, end, &s, &n)) return 0;
        v->is_str = 1; v->str = s; v->len = n;
        break;
    }
    case 0x0e: { /* strp */
        if (p + ctx->offset_size > end) return 0;
        uint64_t off = ctx->offset_size == 8 ? rex_rd64(p) : rex_rd32(p);
        p += ctx->offset_size;
        if (!dinfo_str_at(ctx->strsec, ctx->strsz, off, &v->str, &v->len)) return 0;
        v->is_str = 1;
        break;
    }
    case 0x1f: { /* line_strp */
        if (p + ctx->offset_size > end) return 0;
        uint64_t off = ctx->offset_size == 8 ? rex_rd64(p) : rex_rd32(p);
        p += ctx->offset_size;
        if (!dinfo_str_at(ctx->linesec, ctx->linesz, off, &v->str, &v->len)) return 0;
        v->is_str = 1;
        break;
    }
    case 0x11: if (p + 1 > end) return 0; v->u = *p++; v->is_ref = 1; v->ref_off = ctx->cu_off + v->u; break;
    case 0x12: if (p + 2 > end) return 0; v->u = rex_rd16(p); p += 2; v->is_ref = 1; v->ref_off = ctx->cu_off + v->u; break;
    case 0x13: if (p + 4 > end) return 0; v->u = rex_rd32(p); p += 4; v->is_ref = 1; v->ref_off = ctx->cu_off + v->u; break;
    case 0x14: if (p + 8 > end) return 0; v->u = rex_rd64(p); p += 8; v->is_ref = 1; v->ref_off = ctx->cu_off + v->u; break;
    case 0x15: if (!read_uleb(&p, end, &v->u)) return 0; v->is_ref = 1; v->ref_off = ctx->cu_off + v->u; break;
    case 0x10: { /* ref_addr */
        uint64_t sz = ctx->version == 2 ? ctx->addr_size : ctx->offset_size;
        if (p + sz > end) return 0;
        v->u = sz == 8 ? rex_rd64(p) : sz == 4 ? rex_rd32(p) : sz == 2 ? rex_rd16(p) : *p;
        p += sz;
        v->is_ref = 1; v->ref_off = ctx->debug_info_off + v->u;
        break;
    }
    case 0x17: /* sec_offset */
        if (p + ctx->offset_size > end) return 0;
        v->u = ctx->offset_size == 8 ? rex_rd64(p) : rex_rd32(p);
        p += ctx->offset_size;
        break;
    case 0x19: v->u = 1; break;
    case 0x1e: if (p + 16 > end) return 0; p += 16; break;
    case 0x20: if (p + 8 > end) return 0; v->u = rex_rd64(p); p += 8; break;
    case 0x1c: if (p + 4 > end) return 0; v->u = rex_rd32(p); p += 4; break;
    case 0x24: if (p + 8 > end) return 0; v->u = rex_rd64(p); p += 8; break;
    case 0x1d: if (p + ctx->offset_size > end) return 0; v->u = ctx->offset_size == 8 ? rex_rd64(p) : rex_rd32(p); p += ctx->offset_size; break;
    case 0x1a: case 0x25: case 0x26: case 0x27: case 0x28: { /* strx */
        uint64_t idx = 0;
        if (form == 0x1a) {
            if (!read_uleb(&p, end, &idx)) return 0;
        } else {
            unsigned sz = (unsigned)(form - 0x24);
            if (p + sz > end) return 0;
            for (unsigned b = 0; b < sz; ++b) idx |= (uint64_t)p[b] << (b * 8);
            p += sz;
        }
        if (!dinfo_read_strx(ctx, idx, &v->str, &v->len)) return 0;
        v->is_str = 1;
        break;
    }
    case 0x1b: case 0x29: case 0x2a: case 0x2b: case 0x2c: { /* addrx */
        uint64_t idx = 0;
        if (form == 0x1b) {
            if (!read_uleb(&p, end, &idx)) return 0;
        } else {
            unsigned sz = (unsigned)(form - 0x28);
            if (p + sz > end) return 0;
            for (unsigned b = 0; b < sz; ++b) idx |= (uint64_t)p[b] << (b * 8);
            p += sz;
        }
        if (!dinfo_read_addrx(ctx, idx, &v->u)) return 0;
        v->is_addr = 1;
        break;
    }
    case 0x22: case 0x23: { /* loclistx/rnglistx */
        if (!read_uleb(&p, end, &v->u)) return 0;
        break;
    }
    default:
        return 0;
    }
    *pp = p;
    return 1;
}

static int dwarf_stream_offset(const uint8_t *base, uint64_t off, uint64_t *v)
{
    if (off + 8 <= G.size) { *v = rex_rd64(base + off); return 1; }
    return 0;
}

static uint32_t dwarf_type_append(uint16_t tag, const DInfoValue *name, uint32_t cu)
{
    if (G.ndtypes == G.capdtypes) {
        size_t nc = G.capdtypes ? G.capdtypes * 2 : 128;
        RexDwarfType *next = realloc(G.dtypes, nc * sizeof *next);
        if (!next) return UINT32_MAX;
        G.dtypes = next;
        G.capdtypes = nc;
    }
    RexDwarfType *t = &G.dtypes[G.ndtypes];
    memset(t, 0, sizeof *t);
    t->tag = tag;
    t->cu = cu;
    if (name && name->is_str) {
        t->name = name->str;
        t->name_len = name->len;
        t->has_name = 1;
    }
    return (uint32_t)G.ndtypes++;
}

static void dwarf_type_add_member(uint32_t ti, const DInfoValue *name,
                                  uint64_t type_off, int has_type,
                                  int64_t off_bits, int has_off,
                                  int64_t cval, int has_const, int enumerator)
{
    if (ti == UINT32_MAX || ti >= G.ndtypes)
        return;
    RexDwarfType *t = &G.dtypes[ti];
    if (t->nmembers == t->capmembers) {
        size_t nc = t->capmembers ? t->capmembers * 2 : 8;
        RexDwarfMember *next = realloc(t->members, nc * sizeof *next);
        if (!next) return;
        t->members = next;
        t->capmembers = nc;
    }
    RexDwarfMember *m = &t->members[t->nmembers++];
    memset(m, 0, sizeof *m);
    if (name && name->is_str) {
        m->name = name->str;
        m->name_len = name->len;
    }
    if (has_type) {
        m->has_type = 1;
        m->type_off = type_off;
    }
    if (has_off) {
        m->has_offset = 1;
        m->offset_bits = (uint64_t)off_bits;
    }
    if (has_const) {
        m->has_const = 1;
        m->const_value = cval;
    }
    m->is_enumerator = (uint8_t)enumerator;
}

static void dwarf_parse_unit(const uint8_t *unit, const uint8_t *unit_end,
                             unsigned offset_size, unsigned version, unsigned addr_size,
                             uint64_t abbrev_off, uint64_t cu_file_off, uint32_t cu_idx,
                             const uint8_t *strsec, size_t strsz,
                             const uint8_t *linesec, size_t linesz,
                             const uint8_t *stroffsec, size_t stroffsz,
                             const uint8_t *addrsec, size_t addrsz,
                             uint64_t debug_info_off)
{
    DAbbrevTable tab;
    if (!dabbrev_parse(abbrev_off, &tab)) {
        dabbrev_free(&tab);
        return;
    }
    DInfoCtx ctx = {
        .unit_start = unit,
        .unit_end = unit_end,
        .strsec = strsec, .strsz = strsz,
        .linesec = linesec, .linesz = linesz,
        .stroffsec = stroffsec, .stroffsz = stroffsz,
        .addrsec = addrsec, .addrsz = addrsz,
        .cu_off = cu_file_off,
        .debug_info_off = debug_info_off,
        .offset_size = offset_size,
        .addr_size = addr_size,
        .version = version,
    };
    const uint8_t *p = unit;
    struct { int32_t type_idx; uint16_t tag; } stack[128];
    size_t depth = 0;
    int first = 1;
    while (p < unit_end) {
        uint64_t die_file_off = (uint64_t)(p - G.map);
        uint64_t code = 0;
        if (!read_uleb(&p, unit_end, &code))
            break;
        if (code == 0) {
            if (depth > 0) {
                depth--;
                if (depth == 0)
                    break;
                continue;
            }
            break;
        }
        const DAbbrev *ab = dabbrev_find(&tab, code);
        if (!ab)
            break;
        DInfoCtx saved_ctx = ctx;
        DInfoValue name = {0}, comp_dir = {0}, producer = {0}, typeval = {0};
        DInfoValue low_pc = {0}, high_pc = {0}, byte_size = {0};
        DInfoValue data_member = {0}, bit_offset = {0}, const_val = {0};
        DInfoValue str_off_base = {0}, addr_base = {0}, origin = {0};
        DInfoValue location = {0}, decl_file = {0}, decl_line = {0};
        int have_byte_size = 0, have_type = 0, have_data_member = 0;
        int have_bit_offset = 0, have_const = 0, have_low_pc = 0, have_high_pc = 0;
        int have_origin = 0, have_location = 0, have_decl_file = 0, have_decl_line = 0;
        for (size_t ai = 0; ai < ab->nattrs; ++ai) {
            DInfoValue v;
            if (!dinfo_read_attr(&ctx, &p, unit_end, &ab->attrs[ai], &v)) {
                p = unit_end;
                break;
            }
            uint64_t an = ab->attrs[ai].name;
            switch (an) {
            case 0x03: name = v; break;
            case 0x1b: comp_dir = v; break;
            case 0x25: producer = v; break;
            case 0x11: low_pc = v; have_low_pc = 1; break;
            case 0x12: high_pc = v; have_high_pc = 1; break;
            case 0x0b: byte_size = v; have_byte_size = 1; break;
            case 0x49: typeval = v; have_type = 1; break;
            case 0x38: data_member = v; have_data_member = 1; break;
            case 0x0c: bit_offset = v; have_bit_offset = 1; break;
            case 0x1c: const_val = v; have_const = 1; break;
            case 0x72: str_off_base = v; break;
            case 0x73: addr_base = v; break;
            case 0x31: origin = v; have_origin = 1; break;
            case 0x47: origin = v; have_origin = 1; break;
            case 0x02: location = v; have_location = 1; break;
            case 0x3a: decl_file = v; have_decl_file = 1; break;
            case 0x3b: decl_line = v; have_decl_line = 1; break;
            default: break;
            }
        }
        if (p >= unit_end && first)
            break;
        if (first) {
            RexDwarfUnit *u = NULL;
            if (G.ndunits == G.capdunits) {
                size_t nc = G.capdunits ? G.capdunits * 2 : 8;
                RexDwarfUnit *next = realloc(G.dunits, nc * sizeof *next);
                if (next) { G.dunits = next; G.capdunits = nc; }
            }
            if (G.ndunits < G.capdunits) {
                u = &G.dunits[G.ndunits++];
                memset(u, 0, sizeof *u);
                u->offset = cu_file_off;
                u->version = (uint16_t)version;
                u->addr_size = (uint8_t)addr_size;
                u->is_dwarf64 = offset_size == 8;
                if (name.is_str) { u->name = name.str; u->name_len = name.len; }
                if (comp_dir.is_str) { u->comp_dir = comp_dir.str; u->comp_dir_len = comp_dir.len; }
                if (producer.is_str) { u->producer = producer.str; u->producer_len = producer.len; }
                if (have_low_pc) u->low_pc = low_pc.u;
                u->str_offsets_base = str_off_base.u;
                u->addr_base = addr_base.u;
            }
            if (str_off_base.u) ctx.str_offsets_base = str_off_base.u;
            if (addr_base.u) ctx.addr_base = addr_base.u;
            if (ab->children && depth < 128) {
                stack[depth].type_idx = -1;
                stack[depth].tag = (uint16_t)ab->tag;
                depth++;
            } else if (!ab->children) {
                break;
            }
            first = 0;
            continue;
        }
        int32_t new_type = -1;
        uint16_t tag = (uint16_t)ab->tag;
        int is_type = (tag == 0x13 || tag == 0x02 || tag == 0x17 || tag == 0x04
                       || tag == 0x16 || tag == 0x24 || tag == 0x0f || tag == 0x10
                       || tag == 0x26 || tag == 0x35 || tag == 0x37 || tag == 0x01
                       || tag == 0x21 || tag == 0x2e || tag == 0x34);
        if (is_type) {
            uint32_t ti = dwarf_type_append(tag, &name, cu_idx);
            if (ti != UINT32_MAX) {
                new_type = (int32_t)ti;
                RexDwarfType *t = &G.dtypes[ti];
                t->die_off = die_file_off;
                if (have_byte_size) {
                    t->byte_size = byte_size.u;
                    t->has_size = 1;
                }
                if (have_type && typeval.is_ref) {
                    t->type_off = typeval.ref_off;
                    t->has_type = 1;
                }
                if (have_origin && origin.is_ref) {
                    t->origin_off = origin.ref_off;
                    t->has_origin = 1;
                }
                if (have_low_pc) {
                    t->low_pc = low_pc.u;
                    t->has_low_pc = 1;
                    if (have_high_pc) {
                        if (high_pc.is_addr)
                            t->high_pc = high_pc.u;
                        else
                            t->high_pc = low_pc.u + high_pc.u;
                    }
                }
                if (have_location && location.is_block && location.block_len) {
                    t->loc = location.block;
                    t->loc_len = location.block_len;
                    t->has_loc = 1;
                    if (location.block_len >= 1 + addr_size && location.block[0] == 0x03) {
                        uint64_t a = 0;
                        for (unsigned b = 0; b < addr_size && b < 8; ++b)
                            a |= (uint64_t)location.block[1 + b] << (b * 8);
                        t->loc_addr = a;
                        t->has_loc_addr = 1;
                    } else if (location.block[0] == 0xa1) {
                        const uint8_t *lp = location.block + 1;
                        uint64_t idx = 0, a = 0;
                        if (read_uleb(&lp, location.block + location.block_len, &idx)
                            && dinfo_read_addrx(&ctx, idx, &a)) {
                            t->loc_addr = a;
                            t->has_loc_addr = 1;
                        }
                    }
                }
                if (have_decl_file && !decl_file.is_str) {
                    t->decl_file = decl_file.u;
                    t->has_decl_file = 1;
                }
                if (have_decl_line && !decl_line.is_str) {
                    t->decl_line = decl_line.u;
                    t->has_decl_line = 1;
                }
            }
        }
        if ((tag == 0x0d || tag == 0x28 || tag == 0x05) && depth > 0
            && !(tag == 0x05 && !name.is_str && !have_type)) {
            int32_t parent = -1;
            for (size_t k = depth; k > 0; --k) {
                if (stack[k - 1].type_idx >= 0) {
                    parent = stack[k - 1].type_idx;
                    break;
                }
            }
            int has_off = 0;
            int64_t off_bits = 0;
            if (have_data_member && data_member.is_block && data_member.block_len >= 2
                && data_member.block[0] == 0x23) {
                const uint8_t *bp = data_member.block + 1;
                uint64_t val = 0;
                if (read_uleb(&bp, data_member.block + data_member.block_len, &val)) {
                    has_off = 1;
                    off_bits = (int64_t)(val * 8);
                }
            } else if (have_data_member && !data_member.is_str) {
                has_off = 1;
                off_bits = (int64_t)data_member.u * 8;
            }
            if (have_bit_offset) {
                has_off = 1;
                off_bits = (int64_t)bit_offset.u;
            }
            dwarf_type_add_member((uint32_t)parent, &name,
                                  typeval.ref_off, have_type && typeval.is_ref,
                                  off_bits, has_off,
                                  (int64_t)const_val.u, have_const || tag == 0x28,
                                  tag == 0x28);
        }
        if (ab->children && depth < 128) {
            stack[depth].type_idx = new_type;
            stack[depth].tag = tag;
            depth++;
        }
        (void)saved_ctx;
    }
    dabbrev_free(&tab);
}

static void ensure_dwarf_loaded(void)
{
    if (G.dwarf_loaded)
        return;
    G.dwarf_loaded = 1;
    G.dwarf_valid = 0;
    const RexSec *di = find_section_name(".debug_info");
    if (!di || di->size == 0 || di->off > G.size || di->size > G.size - di->off)
        return;
    const RexSec *ss = find_section_name(".debug_str");
    const RexSec *lss = find_section_name(".debug_line_str");
    const RexSec *sos = find_section_name(".debug_str_offsets");
    const RexSec *ads = find_section_name(".debug_addr");
    const uint8_t *strsec = NULL, *linesec = NULL, *stroffsec = NULL, *addrsec = NULL;
    size_t strsz = 0, linesz = 0, stroffsz = 0, addrsz = 0;
    if (ss && ss->off <= G.size && ss->size <= G.size - ss->off) { strsec = G.map + ss->off; strsz = ss->size; }
    if (lss && lss->off <= G.size && lss->size <= G.size - lss->off) { linesec = G.map + lss->off; linesz = lss->size; }
    if (sos && sos->off <= G.size && sos->size <= G.size - sos->off) { stroffsec = G.map + sos->off; stroffsz = sos->size; }
    if (ads && ads->off <= G.size && ads->size <= G.size - ads->off) { addrsec = G.map + ads->off; addrsz = ads->size; }
    const uint8_t *base = G.map + di->off;
    const uint8_t *end = base + di->size;
    const uint8_t *p = base;
    uint32_t cu_idx = 0;
    while (p + 4 <= end) {
        const uint8_t *unit = p;
        uint64_t len = rex_rd32(p);
        p += 4;
        unsigned offset_size = 4;
        if (len == 0xffffffffu) {
            if (p + 8 > end) break;
            len = rex_rd64(p);
            p += 8;
            offset_size = 8;
        }
        if (len == 0 || len > (uint64_t)(end - p)) break;
        const uint8_t *unit_end = p + len;
        if (p + 2 > unit_end) break;
        uint16_t version = rex_rd16(p);
        p += 2;
        if (version < 2 || version > 5) { p = unit_end; continue; }
        uint8_t unit_type = 1;
        unsigned addr_size = 8;
        if (version >= 5) {
            if (p + 2 > unit_end) { p = unit_end; continue; }
            unit_type = *p++;
            addr_size = *p++;
        }
        if (version >= 5 && unit_type != 1 && unit_type != 3) {
            p = unit_end;
            continue;
        }
        if (p + offset_size > unit_end) { p = unit_end; continue; }
        uint64_t abbrev_off = offset_size == 8 ? rex_rd64(p) : rex_rd32(p);
        p += offset_size;
        if (version <= 4) {
            if (p >= unit_end) { p = unit_end; continue; }
            addr_size = *p++;
        }
        uint64_t cu_file_off = (uint64_t)(unit - G.map);
        dwarf_parse_unit(p, unit_end, offset_size, version, addr_size,
                         abbrev_off, cu_file_off, cu_idx,
                         strsec, strsz, linesec, linesz,
                         stroffsec, stroffsz, addrsec, addrsz,
                         di->off);
        cu_idx++;
        p = unit_end;
    }
    G.dwarf_valid = G.ndtypes > 0 || G.ndunits > 0;
}

static const RexDwarfType *dwarf_type_by_off(uint64_t off)
{
    size_t lo = 0, hi = G.ndtypes;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (G.dtypes[mid].die_off < off) lo = mid + 1; else hi = mid;
    }
    if (lo < G.ndtypes && G.dtypes[lo].die_off == off)
        return &G.dtypes[lo];
    return NULL;
}

static void dwarf_type_label_into(uint64_t off, Buf *b, int depth)
{
    if (depth > 8)
        return;
    const RexDwarfType *t = dwarf_type_by_off(off);
    if (!t)
        return;
    if (t->has_name) {
        buf_put(b, t->name, t->name_len);
        return;
    }
    switch (t->tag) {
    case 0x0f: /* pointer */
        dwarf_type_label_into(t->type_off, b, depth + 1);
        if (b->len == 0) buf_lit(b, "void");
        buf_ch(b, '*');
        break;
    case 0x10: /* reference */
        dwarf_type_label_into(t->type_off, b, depth + 1);
        if (b->len == 0) buf_lit(b, "void");
        buf_ch(b, '&');
        break;
    case 0x26: /* const */
        buf_lit(b, "const ");
        dwarf_type_label_into(t->type_off, b, depth + 1);
        break;
    case 0x35: /* volatile */
        buf_lit(b, "volatile ");
        dwarf_type_label_into(t->type_off, b, depth + 1);
        break;
    case 0x16: /* typedef */
    case 0x37: /* restrict */
        dwarf_type_label_into(t->type_off, b, depth + 1);
        break;
    case 0x01: /* array */
        dwarf_type_label_into(t->type_off, b, depth + 1);
        buf_lit(b, "[]");
        break;
    default:
        break;
    }
}

static const RexDwarfType *dwarf_metadata_type(const RexDwarfType *t)
{
    for (int depth = 0; t && depth < 8; ++depth) {
        if (t->has_name && t->has_type)
            return t;
        if (!t->has_origin)
            return t;
        const RexDwarfType *o = dwarf_type_by_off(t->origin_off);
        if (!o)
            return t;
        t = o;
    }
    return t;
}

static const RexDwarfType *dwarf_subprogram_at(uint64_t addr)
{
    for (size_t i = 0; i < G.ndtypes; ++i) {
        const RexDwarfType *t = &G.dtypes[i];
        if (t->tag != 0x2e || !t->has_low_pc || t->high_pc <= t->low_pc)
            continue;
        if (addr >= t->low_pc && addr < t->high_pc)
            return t;
    }
    return NULL;
}

static const char *dwarf_tag_name(uint16_t tag)
{
    switch (tag) {
    case 0x13: return "struct";
    case 0x02: return "class";
    case 0x17: return "union";
    case 0x04: return "enum";
    case 0x16: return "typedef";
    case 0x24: return "base";
    case 0x0f: return "pointer";
    case 0x10: return "reference";
    case 0x26: return "const";
    case 0x35: return "volatile";
    case 0x37: return "restrict";
    case 0x01: return "array";
    case 0x21: return "subrange";
    case 0x05: return "formal_parameter";
    case 0x2e: return "subprogram";
    case 0x34: return "variable";
    default: return "other";
    }
}

static const char *dwarf_x86_reg_name(unsigned n)
{
    static const char *const names[17] = {
        "rax", "rdx", "rcx", "rbx", "rsi", "rdi", "rbp", "rsp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip"
    };
    return n < 17 ? names[n] : NULL;
}

static int dwarf_format_location(const RexDwarfType *t, const char **kind_out, Buf *b)
{
    if (!t->has_loc || !t->loc_len)
        return 0;
    const uint8_t *p = t->loc;
    const uint8_t *end = p + t->loc_len;
    if (t->has_loc_addr) {
        *kind_out = "address";
        buf_hex(b, t->loc_addr);
        return 1;
    }
    if (p < end && *p >= 0x50 && *p <= 0x6f) {
        const char *rn = dwarf_x86_reg_name((unsigned)(*p - 0x50));
        if (rn) {
            *kind_out = "reg";
            buf_lit(b, rn);
            return 1;
        }
    }
    if (p < end && *p >= 0x70 && *p <= 0x8f) {
        unsigned rn = (unsigned)(*p - 0x70);
        const char *name = dwarf_x86_reg_name(rn);
        p++;
        int64_t off = 0;
        if (p >= end || !read_sleb(&p, end, &off))
            return 0;
        *kind_out = "breg";
        if (name) buf_lit(b, name);
        else { buf_lit(b, "reg"); buf_dec(b, rn); }
        if (off >= 0) { buf_ch(b, '+'); buf_dec(b, (uint64_t)off); }
        else { buf_ch(b, '-'); buf_dec(b, (uint64_t)(-(off + 1)) + 1); }
        return 1;
    }
    if (p < end && *p == 0x91) {
        p++;
        int64_t off = 0;
        if (p >= end || !read_sleb(&p, end, &off))
            return 0;
        *kind_out = "fbreg";
        buf_i64(b, off);
        return 1;
    }
    if (p < end && *p == 0x9c) {
        *kind_out = "cfa";
        buf_lit(b, "cfa");
        return 1;
    }
    static const char hx[] = "0123456789abcdef";
    *kind_out = "expr";
    size_t n = t->loc_len < 64 ? t->loc_len : 64;
    for (size_t i = 0; i < n; ++i) {
        buf_ch(b, hx[t->loc[i] >> 4]);
        buf_ch(b, hx[t->loc[i] & 15]);
    }
    return 1;
}

static int emit_dwarf_query(Buf *out, uint64_t cursor, uint64_t limit,
                            const uint8_t *name, size_t name_len)
{
    if (limit == 0 || limit > 512)
        return AN_ERR_ARGS;
    ensure_dwarf_loaded();
    buf_ch(out, '{');
    int first = 1;
    buf_dec_field(out, "schema_version", 1, &first);
    buf_bool_field(out, "available", G.dwarf_valid, &first);
    buf_key(out, "units", &first);
    buf_ch(out, '[');
    for (size_t i = 0; i < G.ndunits; ++i) {
        const RexDwarfUnit *u = &G.dunits[i];
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int uf = 1;
        buf_hex_field(out, "offset", u->offset, &uf);
        buf_dec_field(out, "version", u->version, &uf);
        buf_dec_field(out, "address_size", u->addr_size, &uf);
        if (u->name) buf_str_field(out, "name", u->name, u->name_len, &uf);
        if (u->comp_dir) buf_str_field(out, "comp_dir", u->comp_dir, u->comp_dir_len, &uf);
        if (u->producer) buf_str_field(out, "producer", u->producer, u->producer_len, &uf);
        if (u->low_pc) buf_hex_field(out, "low_pc", u->low_pc, &uf);
        if (u->str_offsets_base) buf_hex_field(out, "str_offsets_base", u->str_offsets_base, &uf);
        if (u->addr_base) buf_hex_field(out, "addr_base", u->addr_base, &uf);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_dec_field(out, "type_count", G.ndtypes, &first);
    buf_key(out, "types", &first);
    buf_ch(out, '[');
    Buf tbuf = {0};
    size_t i = cursor < G.ndtypes ? (size_t)cursor : G.ndtypes;
    uint64_t rows = 0;
    int more = 0;
    uint64_t next = 0;
    while (i < G.ndtypes) {
        const RexDwarfType *t = &G.dtypes[i];
        const RexDwarfType *meta = dwarf_metadata_type(t);
        int match = 1;
        if (name_len > 0) {
            match = 0;
            if (meta->has_name && meta->name_len >= name_len) {
                for (size_t k = 0; k + name_len <= meta->name_len; ++k) {
                    if (memcmp(meta->name + k, name, name_len) == 0) {
                        match = 1;
                        break;
                    }
                }
            }
        }
        if (!match) {
            i++;
            continue;
        }
        if (rows == limit) {
            more = 1;
            next = i;
            break;
        }
        if (rows) buf_ch(out, ',');
        buf_ch(out, '{');
        int tf = 1;
        if (meta->has_name)
            buf_str_field(out, "name", meta->name, meta->name_len, &tf);
        buf_key(out, "kind", &tf);
        const char *kn = dwarf_tag_name(t->tag);
        buf_json_cstr(out, kn, strlen(kn));
        buf_hex_field(out, "offset", t->die_off, &tf);
        if (t->has_size) buf_hex_field(out, "size", t->byte_size, &tf);
        buf_dec_field(out, "cu", t->cu, &tf);
        if (t->has_low_pc) {
            buf_hex_field(out, "low_pc", t->low_pc, &tf);
            if (t->high_pc > t->low_pc)
                buf_hex_field(out, "high_pc", t->high_pc, &tf);
        }
        if (t->has_decl_file) buf_dec_field(out, "decl_file", t->decl_file, &tf);
        if (t->has_decl_line) buf_dec_field(out, "decl_line", t->decl_line, &tf);
        if (t->has_loc) {
            const char *lk = NULL;
            Buf lb = {0};
            if (dwarf_format_location(t, &lk, &lb) && lk) {
                buf_key(out, "location_kind", &tf);
                buf_json_cstr(out, lk, strlen(lk));
                buf_key(out, "location", &tf);
                buf_json_str(out, lb.data, lb.len);
            }
            free(lb.data);
        }
        if (meta->has_type) {
            buf_reset(&tbuf);
            dwarf_type_label_into(meta->type_off, &tbuf, 0);
            if (tbuf.len)
                buf_str_field(out, "type", tbuf.data, tbuf.len, &tf);
            else
                buf_hex_field(out, "type_offset", meta->type_off, &tf);
        }
        if (meta->nmembers) {
            buf_key(out, "members", &tf);
            buf_ch(out, '[');
            for (size_t mi = 0; mi < meta->nmembers; ++mi) {
                const RexDwarfMember *m = &meta->members[mi];
                if (mi) buf_ch(out, ',');
                buf_ch(out, '{');
                int mf = 1;
                if (m->name)
                    buf_str_field(out, "name", m->name, m->name_len, &mf);
                buf_dec_field(out, "kind", m->is_enumerator ? 1 : 0, &mf);
                if (m->has_type) {
                    buf_reset(&tbuf);
                    dwarf_type_label_into(m->type_off, &tbuf, 0);
                    if (tbuf.len)
                        buf_str_field(out, "type", tbuf.data, tbuf.len, &mf);
                    else
                        buf_hex_field(out, "type_offset", m->type_off, &mf);
                }
                if (m->has_offset) buf_dec_field(out, "offset_bits", m->offset_bits, &mf);
                if (m->has_const) {
                    buf_key(out, "value", &mf);
                    buf_i64(out, m->const_value);
                }
                buf_ch(out, '}');
            }
            buf_ch(out, ']');
        }
        buf_ch(out, '}');
        rows++;
        i++;
    }
    buf_ch(out, ']');
    buf_key(out, "stop_reason", &first);
    buf_json_cstr(out, more ? "page_limit" : "end", more ? 10 : 3);
    if (more) {
        buf_lit(out, ",\"next_cursor\":\"");
        buf_hex(out, next);
        buf_ch(out, '"');
    }
    buf_ch(out, '}');
    free(tbuf.data);
    return AN_OK;
}

typedef struct {
    int valid;
    int kind; /* 0 = compare lhs vs rhs, 1 = result expression, 2 = bitwise test */
    char lhs[256];
    char rhs[256];
} DCond;

static void dec_copy_buf(char *dst, size_t cap, const Buf *b)
{
    size_t n = b->len < cap - 1 ? b->len : cap - 1;
    if (n)
        memcpy(dst, b->data, n);
    dst[n] = 0;
}

static void dec_put_type(Buf *b, unsigned size)
{
    switch (size) {
    case 1: buf_lit(b, "u8"); break;
    case 2: buf_lit(b, "u16"); break;
    case 4: buf_lit(b, "u32"); break;
    case 8: buf_lit(b, "u64"); break;
    case 16: buf_lit(b, "u128"); break;
    default: buf_lit(b, "u8"); break;
    }
}

static void dec_put_imm(Buf *b, int64_t v)
{
    if (v < 0) {
        buf_ch(b, '-');
        buf_hex(b, (uint64_t)(-(v + 1)) + 1);
    } else {
        buf_hex(b, (uint64_t)v);
    }
}

static const RexDwarfType *dwarf_resolve_qual(uint64_t off)
{
    const RexDwarfType *t = dwarf_type_by_off(off);
    for (int depth = 0; t && depth < 12; ++depth) {
        if (t->has_origin) {
            const RexDwarfType *o = dwarf_type_by_off(t->origin_off);
            if (o && o != t) { t = o; continue; }
        }
        if ((t->tag == 0x16 || t->tag == 0x26 || t->tag == 0x35 || t->tag == 0x37)
            && t->has_type) {
            const RexDwarfType *nt = dwarf_type_by_off(t->type_off);
            if (nt && nt != t) { t = nt; continue; }
        }
        break;
    }
    return t;
}

static const RexDwarfType *dwarf_pointee_struct(uint64_t type_off)
{
    const RexDwarfType *t = dwarf_resolve_qual(type_off);
    if (t && t->tag == 0x0f && t->has_type)
        t = dwarf_resolve_qual(t->type_off);
    if (t && (t->tag == 0x13 || t->tag == 0x02 || t->tag == 0x17))
        return t;
    return NULL;
}

static const RexDwarfMember *dwarf_member_at(const RexDwarfType *st, uint64_t byte_off)
{
    if (!st)
        return NULL;
    for (size_t i = 0; i < st->nmembers; ++i) {
        const RexDwarfMember *m = &st->members[i];
        if (!m->is_enumerator && m->has_offset
            && (m->offset_bits >> 3) == byte_off)
            return m;
    }
    return NULL;
}

static int dwarf_type_is_array(uint64_t type_off)
{
    const RexDwarfType *t = dwarf_resolve_qual(type_off);
    return t && t->tag == 0x01;
}

static const RexDwarfType *dwarf_variable_at_addr(uint64_t addr)
{
    for (size_t i = 0; i < G.ndtypes; ++i) {
        const RexDwarfType *t = &G.dtypes[i];
        if (t->tag == 0x34 && t->has_loc_addr && t->loc_addr == addr) {
            const RexDwarfType *meta = dwarf_metadata_type(t);
            return meta && meta->has_name ? meta : t;
        }
    }
    return NULL;
}

static char dec_alias_buf[16][96];
static const char *dec_alias_name[16];
static const RexDwarfType *dec_alias_struct[16];
static const char *const dec_canon_reg_names[16] = {
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"
};

static void dec_put_canon_reg(Buf *b, unsigned idx)
{
    if (idx < 16 && dec_alias_name[idx]) {
        buf_lit(b, dec_alias_name[idx]);
        return;
    }
    if (idx < 16)
        buf_lit(b, dec_canon_reg_names[idx]);
    else
        buf_lit(b, "reg");
}

static void dec_put_reg(Buf *b, unsigned reg)
{
    int ci = reg_canon_idx(reg);
    if (ci >= 0 && dec_alias_name[ci]) {
        buf_lit(b, dec_alias_name[ci]);
        return;
    }
    const char *name = cs_reg_name(G.cfg_handle, reg);
    if (name && *name)
        buf_lit(b, name);
    else
        buf_lit(b, "reg");
}

static void dec_put_mem_addr(Buf *b, const cs_x86_op *op, const cs_insn *insn)
{
    const cs_x86 *x = &insn->detail->x86;
    (void)x;
    int segmented = 0;
    if (op->mem.segment != X86_REG_INVALID) {
        dec_put_reg(b, op->mem.segment);
        buf_ch(b, ':');
        segmented = 1;
    }
    if (op->mem.base == X86_REG_RIP) {
        uint64_t addr = (uint64_t)(insn->address + insn->size + (uint64_t)op->mem.disp);
        dec_put_imm(b, (int64_t)addr);
        return;
    }
    if (segmented && op->mem.base == X86_REG_INVALID
        && op->mem.index == X86_REG_INVALID) {
        dec_put_imm(b, (int64_t)op->mem.disp);
        return;
    }
    int wrote = 0;
    if (op->mem.base != X86_REG_INVALID) {
        dec_put_reg(b, op->mem.base);
        wrote = 1;
    }
    if (op->mem.index != X86_REG_INVALID) {
        if (wrote) buf_lit(b, " + ");
        dec_put_reg(b, op->mem.index);
        if (op->mem.scale > 1) {
            buf_lit(b, " * ");
            buf_dec(b, (uint64_t)op->mem.scale);
        }
        wrote = 1;
    }
    if (op->mem.disp != 0 || !wrote) {
        if (wrote) {
            if (op->mem.disp < 0) {
                buf_lit(b, " - ");
                buf_hex(b, (uint64_t)(-(op->mem.disp + 1)) + 1);
            } else {
                buf_lit(b, " + ");
                buf_hex(b, (uint64_t)op->mem.disp);
            }
        } else {
            dec_put_imm(b, (int64_t)op->mem.disp);
        }
    }
}

static int dec_mem_abs_addr(const cs_x86_op *op, const cs_insn *insn, uint64_t *out)
{
    if (op->type != X86_OP_MEM)
        return 0;
    if (op->mem.base == X86_REG_RIP) {
        *out = (uint64_t)(insn->address + insn->size + (uint64_t)op->mem.disp);
        return 1;
    }
    if (op->mem.base == X86_REG_INVALID && op->mem.index == X86_REG_INVALID) {
        *out = (uint64_t)op->mem.disp;
        return 1;
    }
    return 0;
}

static void dec_render_op(Buf *b, const cs_x86_op *op, const cs_insn *insn, int address_only)
{
    if (op->type == X86_OP_REG) {
        dec_put_reg(b, op->reg);
    } else if (op->type == X86_OP_IMM) {
        dec_put_imm(b, op->imm);
    } else if (op->type == X86_OP_MEM) {
        if (G.dwarf_loaded && G.dwarf_valid) {
            uint64_t abs_addr = 0;
            if (dec_mem_abs_addr(op, insn, &abs_addr)) {
                const RexDwarfType *gv = dwarf_variable_at_addr(abs_addr);
                if (gv && gv->has_name) {
                    if (address_only) buf_ch(b, '&');
                    buf_put(b, gv->name, gv->name_len);
                    return;
                }
            }
            if (op->mem.base != X86_REG_INVALID && op->mem.index == X86_REG_INVALID
                && op->mem.disp >= 0) {
                int bi = reg_canon_idx(op->mem.base);
                const RexDwarfType *st = bi >= 0 ? dec_alias_struct[bi] : NULL;
                const RexDwarfMember *m = st ? dwarf_member_at(st, (uint64_t)op->mem.disp) : NULL;
                if (m && m->name_len) {
                    if (address_only) buf_ch(b, '&');
                    dec_put_reg(b, op->mem.base);
                    buf_lit(b, "->");
                    buf_put(b, m->name, m->name_len);
                    if (m->has_type && dwarf_type_is_array(m->type_off))
                        buf_lit(b, "[0]");
                    return;
                }
            }
        }
        if (address_only) {
            dec_put_mem_addr(b, op, insn);
        } else {
            buf_lit(b, "*(");
            Buf ty = {0};
            dec_put_type(&ty, op->size);
            buf_put(b, ty.data, ty.len);
            free(ty.data);
            buf_lit(b, "*)(");
            dec_put_mem_addr(b, op, insn);
            buf_ch(b, ')');
        }
    } else {
        buf_ch(b, '?');
    }
}

static int dec_build_cond(const DCond *c, const char *mn, Buf *b)
{
    if (!c->valid) {
        buf_lit(b, "flags_");
        buf_lit(b, mn);
        buf_lit(b, "()");
        return 0;
    }
    int eq = 0, ne = 0, slt = 0, sle = 0, sgt = 0, sge = 0;
    int ult = 0, ule = 0, ugt = 0, uge = 0, sign = 0, nosign = 0;
    if (!strcmp(mn, "je") || !strcmp(mn, "jz")) eq = 1;
    else if (!strcmp(mn, "jne") || !strcmp(mn, "jnz")) ne = 1;
    else if (!strcmp(mn, "jl") || !strcmp(mn, "jnge")) slt = 1;
    else if (!strcmp(mn, "jle") || !strcmp(mn, "jng")) sle = 1;
    else if (!strcmp(mn, "jg") || !strcmp(mn, "jnle")) sgt = 1;
    else if (!strcmp(mn, "jge") || !strcmp(mn, "jnl")) sge = 1;
    else if (!strcmp(mn, "jb") || !strcmp(mn, "jnae") || !strcmp(mn, "jc")) ult = 1;
    else if (!strcmp(mn, "jbe") || !strcmp(mn, "jna")) ule = 1;
    else if (!strcmp(mn, "ja") || !strcmp(mn, "jnbe")) ugt = 1;
    else if (!strcmp(mn, "jae") || !strcmp(mn, "jnb") || !strcmp(mn, "jnc")) uge = 1;
    else if (!strcmp(mn, "js")) sign = 1;
    else if (!strcmp(mn, "jns")) nosign = 1;
    else {
        buf_lit(b, "flags_");
        buf_lit(b, mn);
        buf_lit(b, "()");
        return 0;
    }
    if (c->kind == 0) {
        const char *l = c->lhs;
        const char *r = c->rhs;
        if (eq) {
            buf_lit(b, "("); buf_lit(b, l); buf_lit(b, ") == ("); buf_lit(b, r); buf_ch(b, ')');
        } else if (ne) {
            buf_lit(b, "("); buf_lit(b, l); buf_lit(b, ") != ("); buf_lit(b, r); buf_ch(b, ')');
        } else if (slt) {
            buf_lit(b, "(i64)("); buf_lit(b, l); buf_lit(b, ") < (i64)("); buf_lit(b, r); buf_ch(b, ')');
        } else if (sle) {
            buf_lit(b, "(i64)("); buf_lit(b, l); buf_lit(b, ") <= (i64)("); buf_lit(b, r); buf_ch(b, ')');
        } else if (sgt) {
            buf_lit(b, "(i64)("); buf_lit(b, l); buf_lit(b, ") > (i64)("); buf_lit(b, r); buf_ch(b, ')');
        } else if (sge) {
            buf_lit(b, "(i64)("); buf_lit(b, l); buf_lit(b, ") >= (i64)("); buf_lit(b, r); buf_ch(b, ')');
        } else if (ult) {
            buf_lit(b, "(u64)("); buf_lit(b, l); buf_lit(b, ") < (u64)("); buf_lit(b, r); buf_ch(b, ')');
        } else if (ule) {
            buf_lit(b, "(u64)("); buf_lit(b, l); buf_lit(b, ") <= (u64)("); buf_lit(b, r); buf_ch(b, ')');
        } else if (ugt) {
            buf_lit(b, "(u64)("); buf_lit(b, l); buf_lit(b, ") > (u64)("); buf_lit(b, r); buf_ch(b, ')');
        } else if (uge) {
            buf_lit(b, "(u64)("); buf_lit(b, l); buf_lit(b, ") >= (u64)("); buf_lit(b, r); buf_ch(b, ')');
        } else if (sign) {
            buf_lit(b, "(i64)(("); buf_lit(b, l); buf_lit(b, ") - ("); buf_lit(b, r); buf_lit(b, ")) < 0");
        } else if (nosign) {
            buf_lit(b, "(i64)(("); buf_lit(b, l); buf_lit(b, ") - ("); buf_lit(b, r); buf_lit(b, ")) >= 0");
        }
        return 1;
    }
    /* Result/test expressions: lhs holds the expression for result or lhs&rhs. */
    const char *l = c->lhs;
    const char *r = c->rhs;
    if (c->kind == 2) {
        if (eq) { buf_lit(b, "(("); buf_lit(b, l); buf_lit(b, ") & ("); buf_lit(b, r); buf_lit(b, ")) == 0"); return 1; }
        if (ne) { buf_lit(b, "(("); buf_lit(b, l); buf_lit(b, ") & ("); buf_lit(b, r); buf_lit(b, ")) != 0"); return 1; }
        if (sign) { buf_lit(b, "(i64)(("); buf_lit(b, l); buf_lit(b, ") & ("); buf_lit(b, r); buf_lit(b, ")) < 0"); return 1; }
        if (nosign) { buf_lit(b, "(i64)(("); buf_lit(b, l); buf_lit(b, ") & ("); buf_lit(b, r); buf_lit(b, ")) >= 0"); return 1; }
    } else {
        if (eq) { buf_lit(b, "("); buf_lit(b, l); buf_lit(b, ") == 0"); return 1; }
        if (ne) { buf_lit(b, "("); buf_lit(b, l); buf_lit(b, ") != 0"); return 1; }
        if (sign) { buf_lit(b, "(i64)("); buf_lit(b, l); buf_lit(b, ") < 0"); return 1; }
        if (nosign) { buf_lit(b, "(i64)("); buf_lit(b, l); buf_lit(b, ") >= 0"); return 1; }
        if (slt) { buf_lit(b, "(i64)("); buf_lit(b, l); buf_lit(b, ") < 0"); return 1; }
        if (sge) { buf_lit(b, "(i64)("); buf_lit(b, l); buf_lit(b, ") >= 0"); return 1; }
    }
    buf_lit(b, "flags_");
    buf_lit(b, mn);
    buf_lit(b, "()");
    return 0;
}

/* The compare state needs both operands kept separately; unlike the old
   single-string helper above, this mirrors the lightweight text state in a
   form that is easy to audit. */

static int dec_emit_stmt(Buf *out, uint64_t va, const Buf *text,
                         int *first_line, size_t *nlines, size_t max_lines)
{
    if (*nlines >= max_lines)
        return 0;
    if (!*first_line)
        buf_ch(out, ',');
    *first_line = 0;
    buf_ch(out, '{');
    int f = 1;
    buf_hex_field(out, "va", va, &f);
    buf_key(out, "text", &f);
    buf_json_str(out, text->data, text->len);
    buf_ch(out, '}');
    (*nlines)++;
    return 1;
}

static void dec_label(Buf *b, uint64_t va)
{
    buf_lit(b, "L_");
    char tmp[24];
    int n = 0;
    uint64_t v = va;
    do {
        tmp[n++] = "0123456789abcdef"[v & 15];
        v >>= 4;
    } while (v);
    while (n > 0)
        buf_ch(b, tmp[--n]);
    buf_ch(b, ':');
}

static int rblock_compare(const void *a, const void *b)
{
    const RBlock *ra = a, *rb = b;
    if (ra->start < rb->start) return -1;
    if (ra->start > rb->start) return 1;
    return 0;
}

static int cfg_has_block(const CFG *cfg, uint64_t va)
{
    for (size_t i = 0; i < cfg->nblocks; ++i)
        if (cfg->blocks[i].start == va)
            return 1;
    return 0;
}

static void dec_put_name(Buf *b, uint64_t target)
{
    const uint8_t *nm = NULL;
    size_t nl = 0;
    if (find_name_for_target(target, &nm, &nl) && nl > 0) {
        buf_put(b, nm, nl);
        return;
    }
    buf_lit(b, "sub_");
    static const char hx[] = "0123456789abcdef";
    char tmp[20];
    int n = 0;
    uint64_t v = target;
    do { tmp[n++] = hx[v & 15]; v >>= 4; } while (v);
    while (n > 0) buf_ch(b, tmp[--n]);
}

static int emit_decompile_query(Buf *out, uint64_t va)
{
    memset(dec_alias_name, 0, sizeof dec_alias_name);
    memset(dec_alias_struct, 0, sizeof dec_alias_struct);
    RexFunc fcopy;
    if (!fast_resolve_func(va, &fcopy, 1))
        return AN_ERR_NOT_FOUND;
    CFG cfg;
    if (!cfg_parse(fcopy.addr, fcopy.end, &cfg)) {
        cfg_free(&cfg);
        return AN_ERR_NOT_FOUND;
    }
    if (fcopy.end == 0)
        fcopy.end = cfg.computed_end;
    if (cfg.nblocks > 1)
        qsort(cfg.blocks, cfg.nblocks, sizeof *cfg.blocks, rblock_compare);
    const size_t max_lines = 8192;
    size_t nlines = 0;
    int truncated = 0;
    int first_line = 1;
    if (!cfg_ensure_handle()) {
        cfg_free(&cfg);
        return AN_ERR_OOM;
    }
    buf_ch(out, '{');
    int first = 1;
    buf_dec_field(out, "schema_version", 1, &first);
    buf_hex_field(out, "addr", fcopy.addr, &first);
    uint64_t end = fcopy.end > cfg.computed_end ? fcopy.end : cfg.computed_end;
    if (end) {
        buf_hex_field(out, "end", end, &first);
        buf_hex_field(out, "size", end - fcopy.addr, &first);
    }
    buf_key(out, "name", &first);
    emit_func_name(out, &fcopy);
    buf_bool_field(out, "symbol", fcopy.name != NULL && fcopy.name_len > 0, &first);
    buf_bool_field(out, "heuristic", 1, &first);
    buf_key(out, "signature", &first);
    Buf sig = {0};
    const RexDwarfType *sp = NULL;
    if (find_section_name(".debug_info")) {
        ensure_dwarf_loaded();
        sp = dwarf_subprogram_at(fcopy.addr);
    }
    if (sp) {
        const RexDwarfType *meta = dwarf_metadata_type(sp);
        Buf rtype = {0};
        dwarf_type_label_into(meta->type_off, &rtype, 0);
        if (rtype.len)
            buf_put(&sig, rtype.data, rtype.len);
        else
            buf_lit(&sig, "u64");
        free(rtype.data);
        buf_ch(&sig, ' ');
        if (fcopy.name && fcopy.name_len)
            buf_put(&sig, fcopy.name, fcopy.name_len);
        else
            dec_put_name(&sig, fcopy.addr);
        buf_ch(&sig, '(');
        int nparams = 0;
        for (size_t mi = 0; mi < meta->nmembers; ++mi) {
            const RexDwarfMember *m = &meta->members[mi];
            if (m->is_enumerator)
                continue;
            if (nparams) buf_lit(&sig, ", ");
            Buf ptype = {0};
            dwarf_type_label_into(m->type_off, &ptype, 0);
            if (ptype.len)
                buf_put(&sig, ptype.data, ptype.len);
            else
                buf_lit(&sig, "u64");
            free(ptype.data);
            if (m->name_len) {
                buf_ch(&sig, ' ');
                buf_put(&sig, m->name, m->name_len);
            } else {
                buf_lit(&sig, " arg");
                buf_dec(&sig, (uint64_t)nparams);
            }
            nparams++;
        }
        if (nparams == 0)
            buf_lit(&sig, "void");
        buf_ch(&sig, ')');
    } else {
        buf_lit(&sig, "u64 ");
        if (fcopy.name && fcopy.name_len)
            buf_put(&sig, fcopy.name, fcopy.name_len);
        else
            dec_put_name(&sig, fcopy.addr);
        buf_lit(&sig, "(u64 rdi, u64 rsi, u64 rdx, u64 rcx, u64 r8, u64 r9)");
    }
    buf_json_str(out, sig.data, sig.len);
    free(sig.data);
    if (sp) {
        const RexDwarfType *meta = dwarf_metadata_type(sp);
        static const int arg_regs[6] = { 5, 4, 3, 2, 8, 9 };
        size_t pi = 0;
        for (size_t mi = 0; mi < meta->nmembers && pi < 6; ++mi) {
            const RexDwarfMember *m = &meta->members[mi];
            if (m->is_enumerator)
                continue;
            int ci = arg_regs[pi];
            if (m->name_len) {
                size_t n = m->name_len < sizeof dec_alias_buf[ci] - 1
                         ? m->name_len : sizeof dec_alias_buf[ci] - 1;
                memcpy(dec_alias_buf[ci], m->name, n);
                dec_alias_buf[ci][n] = 0;
            } else {
                snprintf(dec_alias_buf[ci], sizeof dec_alias_buf[ci], "arg%zu", pi);
            }
            dec_alias_name[ci] = dec_alias_buf[ci];
            dec_alias_struct[ci] = m->has_type ? dwarf_pointee_struct(m->type_off) : NULL;
            pi++;
        }
    }
    buf_key(out, "lines", &first);
    buf_ch(out, '[');

    Buf line = {0}, tmp1 = {0}, tmp2 = {0}, condb = {0};
    for (size_t bi = 0; bi < cfg.nblocks && !truncated; ++bi) {
        const RBlock *block = &cfg.blocks[bi];
        buf_reset(&line);
        dec_label(&line, block->start);
        if (!dec_emit_stmt(out, block->start, &line, &first_line, &nlines, max_lines)) {
            truncated = 1;
            break;
        }
        DCond cond;
        memset(&cond, 0, sizeof cond);
        for (uint32_t ii = 0; ii < block->insn_count && !truncated; ++ii) {
            const RInsn *ri = &cfg.insns[block->first_insn + ii];
            const uint8_t *cp = ri->bytes;
            size_t clen = ri->size;
            uint64_t a = ri->va;
            if (!cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn)) {
                buf_reset(&line);
                buf_lit(&line, "asm(\"");
                buf_lit(&line, ri->mnemonic);
                buf_lit(&line, " ");
                buf_lit(&line, ri->operands);
                buf_lit(&line, "\");");
                if (!dec_emit_stmt(out, ri->va, &line, &first_line, &nlines, max_lines)) truncated = 1;
                continue;
            }
            const cs_insn *ci = G.cfg_insn;
            const char *mn = ci->mnemonic;
            const cs_x86 *x = &ci->detail->x86;
            unsigned nop = x->op_count;
            buf_reset(&line);

            if (!strcmp(mn, "nop") || !strcmp(mn, "endbr64") || !strcmp(mn, "endbr32")
                || !strcmp(mn, "nopw") || !strcmp(mn, "nopl") || !strcmp(mn, "data16")) {
                continue;
            }
            if (!strncmp(mn, "mov", 3) && strcmp(mn, "movzx") && strcmp(mn, "movsx")
                && strcmp(mn, "movsxd")) {
                if (nop >= 2) {
                    buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                    buf_reset(&tmp2); dec_render_op(&tmp2, &x->operands[1], ci, 0);
                    buf_put(&line, tmp1.data, tmp1.len);
                    buf_lit(&line, " = ");
                    buf_put(&line, tmp2.data, tmp2.len);
                    buf_ch(&line, ';');
                }
            } else if (!strcmp(mn, "lea") && nop >= 2) {
                buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                buf_reset(&tmp2); dec_render_op(&tmp2, &x->operands[1], ci, 1);
                buf_put(&line, tmp1.data, tmp1.len);
                buf_lit(&line, " = ");
                buf_put(&line, tmp2.data, tmp2.len);
                buf_ch(&line, ';');
            } else if ((!strcmp(mn, "movzx") || !strcmp(mn, "movsx") || !strcmp(mn, "movsxd")) && nop >= 2) {
                buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                buf_reset(&tmp2); dec_render_op(&tmp2, &x->operands[1], ci, 0);
                buf_put(&line, tmp1.data, tmp1.len);
                buf_lit(&line, " = ");
                int srcsz = x->operands[1].size;
                if (!strcmp(mn, "movzx")) {
                    buf_lit(&line, "(u64)(u");
                    buf_dec(&line, (uint64_t)srcsz * 8);
                    buf_lit(&line, ")(");
                    buf_put(&line, tmp2.data, tmp2.len);
                    buf_ch(&line, ')');
                } else {
                    buf_lit(&line, "(i64)(i");
                    buf_dec(&line, (uint64_t)srcsz * 8);
                    buf_lit(&line, ")(");
                    buf_put(&line, tmp2.data, tmp2.len);
                    buf_ch(&line, ')');
                }
                buf_ch(&line, ';');
            } else if (!strcmp(mn, "add") || !strcmp(mn, "sub") || !strcmp(mn, "and")
                       || !strcmp(mn, "or") || !strcmp(mn, "xor") || !strcmp(mn, "pxor")
                       || !strcmp(mn, "xorps") || !strcmp(mn, "xorpd") || !strcmp(mn, "shl")
                       || !strcmp(mn, "sal") || !strcmp(mn, "shr") || !strcmp(mn, "sar")
                       || !strcmp(mn, "rol") || !strcmp(mn, "ror")) {
                if (nop >= 2) {
                    buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                    buf_reset(&tmp2); dec_render_op(&tmp2, &x->operands[1], ci, 0);
                    const char *op = !strcmp(mn, "add") ? "+" : !strcmp(mn, "sub") ? "-" :
                                     !strcmp(mn, "and") ? "&" : !strcmp(mn, "or") ? "|" :
                                     (!strcmp(mn, "xor") || !strcmp(mn, "pxor")
                                      || !strcmp(mn, "xorps") || !strcmp(mn, "xorpd")) ? "^" :
                                     !strcmp(mn, "sar") ? ">>" :
                                     !strcmp(mn, "shr") ? ">>" : !strcmp(mn, "rol") ? "<<<" :
                                     !strcmp(mn, "ror") ? ">>>" : "<<";
                    if ((!strcmp(mn, "xor") || !strcmp(mn, "pxor")
                         || !strcmp(mn, "xorps") || !strcmp(mn, "xorpd"))
                        && x->operands[0].type == X86_OP_REG
                        && x->operands[1].type == X86_OP_REG
                        && x->operands[0].reg == x->operands[1].reg) {
                        buf_put(&line, tmp1.data, tmp1.len);
                        buf_lit(&line, " = 0;");
                    } else {
                        buf_put(&line, tmp1.data, tmp1.len);
                        buf_lit(&line, " = (");
                        buf_put(&line, tmp1.data, tmp1.len);
                        buf_lit(&line, ") ");
                        buf_lit(&line, op);
                        buf_lit(&line, " (");
                        buf_put(&line, tmp2.data, tmp2.len);
                        buf_lit(&line, ");");
                    }
                    /* After the assignment the destination text already holds
                       the result, so ZF/SF checks compare that value to zero. */
                    if (!strcmp(mn, "add") || !strcmp(mn, "sub")
                        || !strcmp(mn, "and") || !strcmp(mn, "or") || !strcmp(mn, "xor")
                        || !strcmp(mn, "pxor") || !strcmp(mn, "xorps") || !strcmp(mn, "xorpd")) {
                        cond.valid = 1;
                        cond.kind = 1;
                        dec_copy_buf(cond.lhs, sizeof cond.lhs, &tmp1);
                        cond.rhs[0] = 0;
                    } else {
                        cond.valid = 0;
                    }
                }
            } else if (!strcmp(mn, "inc") || !strcmp(mn, "dec") || !strcmp(mn, "neg") || !strcmp(mn, "not")) {
                if (nop >= 1) {
                    buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                    buf_put(&line, tmp1.data, tmp1.len);
                    if (!strcmp(mn, "inc")) buf_lit(&line, " = (");
                    else if (!strcmp(mn, "dec")) buf_lit(&line, " = (");
                    else if (!strcmp(mn, "neg")) buf_lit(&line, " = -(");
                    else buf_lit(&line, " = ~(");
                    buf_put(&line, tmp1.data, tmp1.len);
                    buf_lit(&line, ");");
                    if (!strcmp(mn, "inc")) {
                        /* fix to += 1 style for readability */
                        line.len = 0;
                        buf_put(&line, tmp1.data, tmp1.len);
                        buf_lit(&line, " = (");
                        buf_put(&line, tmp1.data, tmp1.len);
                        buf_lit(&line, ") + 1;");
                    } else if (!strcmp(mn, "dec")) {
                        line.len = 0;
                        buf_put(&line, tmp1.data, tmp1.len);
                        buf_lit(&line, " = (");
                        buf_put(&line, tmp1.data, tmp1.len);
                        buf_lit(&line, ") - 1;");
                    }
                    cond.valid = 0;
                }
            } else if (!strcmp(mn, "cmp") || !strcmp(mn, "test")) {
                if (nop >= 2) {
                    buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                    buf_reset(&tmp2); dec_render_op(&tmp2, &x->operands[1], ci, 0);
                    cond.valid = 1;
                    cond.kind = !strcmp(mn, "test") ? 2 : 0;
                    dec_copy_buf(cond.lhs, sizeof cond.lhs, &tmp1);
                    dec_copy_buf(cond.rhs, sizeof cond.rhs, &tmp2);
                }
                continue;
            } else if (!strcmp(mn, "jmp") || (mn[0] == 'j' && strcmp(mn, "jmp"))) {
                uint64_t target = 0;
                int direct = 0;
                if (nop >= 1 && x->operands[0].type == X86_OP_IMM) {
                    target = (uint64_t)x->operands[0].imm;
                    direct = 1;
                }
                if (!strcmp(mn, "jmp")) {
                    if (direct) {
                        if (cfg_has_block(&cfg, target)) {
                            buf_lit(&line, "goto ");
                            dec_label(&line, target);
                            line.data[line.len - 1] = ';';
                        } else {
                            buf_lit(&line, "return ");
                            dec_put_name(&line, target);
                            buf_lit(&line, "; /* tail call */");
                        }
                    } else {
                        const RJumpTable *jt = NULL;
                        for (size_t j = 0; j < cfg.njtables; ++j) {
                            if (cfg.jtables[j].site == ri->va) {
                                jt = &cfg.jtables[j];
                                break;
                            }
                        }
                        if (jt && jt->case_count && jt->case_targets) {
                            cond.valid = 0;
                            buf_reset(&line);
                            buf_lit(&line, "/* switch jump table ");
                            buf_hex(&line, jt->table_base);
                            buf_lit(&line, ", ");
                            buf_dec(&line, jt->case_count);
                            buf_lit(&line, " cases */");
                            if (!dec_emit_stmt(out, ri->va, &line, &first_line, &nlines, max_lines))
                                truncated = 1;
                            if (!truncated) {
                                buf_reset(&line);
                                buf_lit(&line, "switch (");
                                dec_put_canon_reg(&line, jt->index_reg);
                                buf_lit(&line, ") {");
                                if (!dec_emit_stmt(out, ri->va, &line, &first_line, &nlines, max_lines))
                                    truncated = 1;
                            }
                            for (uint32_t cj = 0; cj < jt->case_count && !truncated; ++cj) {
                                buf_reset(&line);
                                buf_lit(&line, "  case ");
                                buf_dec(&line, (uint64_t)cj);
                                buf_lit(&line, ": ");
                                uint64_t tgt = jt->case_targets[cj];
                                if (tgt) {
                                    buf_lit(&line, "goto ");
                                    dec_label(&line, tgt);
                                    line.data[line.len - 1] = ';';
                                } else {
                                    buf_lit(&line, "break;");
                                }
                                if (!dec_emit_stmt(out, ri->va, &line, &first_line, &nlines, max_lines))
                                    truncated = 1;
                            }
                            if (!truncated) {
                                buf_reset(&line);
                                buf_ch(&line, '}');
                                if (!dec_emit_stmt(out, ri->va, &line, &first_line, &nlines, max_lines))
                                    truncated = 1;
                            }
                            line.len = 0;
                            continue;
                        }
                        buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                        buf_lit(&line, "goto *(");
                        buf_put(&line, tmp1.data, tmp1.len);
                        buf_lit(&line, ");");
                    }
                } else {
                    buf_lit(&line, "if (");
                    if (direct) {
                        buf_reset(&condb);
                        dec_build_cond(&cond, mn, &condb);
                        buf_put(&line, condb.data, condb.len);
                    } else {
                        buf_lit(&line, "flags_");
                        buf_lit(&line, mn);
                        buf_lit(&line, "()");
                    }
                    buf_lit(&line, ") goto ");
                    if (direct && cfg_has_block(&cfg, target)) {
                        dec_label(&line, target);
                        line.data[line.len - 1] = ';';
                    } else if (direct) {
                        buf_lit(&line, "L_unknown;");
                    } else {
                        buf_lit(&line, "*(");
                        buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                        buf_put(&line, tmp1.data, tmp1.len);
                        buf_lit(&line, ");");
                    }
                }
            } else if (!strcmp(mn, "call")) {
                uint64_t target = 0;
                int direct = 0;
                if (nop >= 1 && x->operands[0].type == X86_OP_IMM) {
                    target = (uint64_t)x->operands[0].imm;
                    direct = 1;
                }
                const uint8_t *iname = NULL;
                size_t iname_len = 0;
                if (!direct && nop >= 1 && x->operands[0].type == X86_OP_MEM
                    && x->operands[0].mem.base == X86_REG_RIP) {
                    uint64_t got = (uint64_t)(ci->address + ci->size + (uint64_t)x->operands[0].mem.disp);
                    const GotRel *gr = got_lookup(got);
                    if (gr) {
                        iname = gr->name;
                        iname_len = gr->name_len;
                    }
                }
                buf_lit(&line, "call ");
                if (direct) {
                    dec_put_name(&line, target);
                } else if (iname) {
                    buf_put(&line, iname, iname_len);
                } else {
                    buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                    buf_lit(&line, "*(");
                    buf_put(&line, tmp1.data, tmp1.len);
                    buf_ch(&line, ')');
                }
                buf_lit(&line, "();");
                cond.valid = 0;
            } else if (!strcmp(mn, "ret") || !strcmp(mn, "retf")) {
                buf_lit(&line, "return rax;");
            } else if (!strcmp(mn, "leave")) {
                buf_lit(&line, "rsp = rbp; rbp = *(u64*)rsp; rsp += 8;");
            } else if (!strcmp(mn, "push")) {
                if (nop >= 1) {
                    buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                    buf_lit(&line, "rsp -= 8; *(u64*)rsp = ");
                    buf_put(&line, tmp1.data, tmp1.len);
                    buf_ch(&line, ';');
                }
            } else if (!strcmp(mn, "pop")) {
                if (nop >= 1) {
                    buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                    buf_put(&line, tmp1.data, tmp1.len);
                    buf_lit(&line, " = *(u64*)rsp; rsp += 8;");
                }
            } else if (!strcmp(mn, "imul")) {
                if (nop == 2) {
                    buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                    buf_reset(&tmp2); dec_render_op(&tmp2, &x->operands[1], ci, 0);
                    buf_put(&line, tmp1.data, tmp1.len);
                    buf_lit(&line, " = (");
                    buf_put(&line, tmp1.data, tmp1.len);
                    buf_lit(&line, ") * (");
                    buf_put(&line, tmp2.data, tmp2.len);
                    buf_lit(&line, ");");
                } else if (nop == 3) {
                    buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                    buf_reset(&tmp2); dec_render_op(&tmp2, &x->operands[1], ci, 0);
                    Buf t3 = {0}; dec_render_op(&t3, &x->operands[2], ci, 0);
                    buf_put(&line, tmp1.data, tmp1.len);
                    buf_lit(&line, " = (");
                    buf_put(&line, tmp2.data, tmp2.len);
                    buf_lit(&line, ") * (");
                    buf_put(&line, t3.data, t3.len);
                    buf_lit(&line, ");");
                    free(t3.data);
                } else if (nop == 1) {
                    buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                    buf_lit(&line, "rax = rax * (");
                    buf_put(&line, tmp1.data, tmp1.len);
                    buf_lit(&line, ");");
                }
                cond.valid = 0;
            } else if (!strcmp(mn, "cqo") || !strcmp(mn, "cdq") || !strcmp(mn, "cwd")) {
                buf_lit(&line, "rdx = (i64)rax < 0 ? -1 : 0;");
            } else if (!strcmp(mn, "cdqe") || !strcmp(mn, "cwde")) {
                buf_lit(&line, "rax = (i64)(i32)rax;");
            } else if (!strcmp(mn, "xchg") && nop >= 2) {
                buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                buf_reset(&tmp2); dec_render_op(&tmp2, &x->operands[1], ci, 0);
                buf_lit(&line, "swap(");
                buf_put(&line, tmp1.data, tmp1.len);
                buf_lit(&line, ", ");
                buf_put(&line, tmp2.data, tmp2.len);
                buf_lit(&line, ");");
            } else if (!strncmp(mn, "set", 3) && nop >= 1) {
                buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                buf_put(&line, tmp1.data, tmp1.len);
                buf_lit(&line, " = (");
                buf_reset(&condb);
                char jn[16];
                snprintf(jn, sizeof jn, "j%s", mn + 3);
                dec_build_cond(&cond, jn, &condb);
                buf_put(&line, condb.data, condb.len);
                buf_lit(&line, ") ? 1 : 0;");
            } else if (!strncmp(mn, "cmov", 4) && nop >= 2) {
                buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                buf_reset(&tmp2); dec_render_op(&tmp2, &x->operands[1], ci, 0);
                buf_put(&line, tmp1.data, tmp1.len);
                buf_lit(&line, " = (");
                char jn[16];
                snprintf(jn, sizeof jn, "j%s", mn + 4);
                buf_reset(&condb);
                dec_build_cond(&cond, jn, &condb);
                buf_put(&line, condb.data, condb.len);
                buf_lit(&line, ") ? (");
                buf_put(&line, tmp2.data, tmp2.len);
                buf_lit(&line, ") : (");
                buf_put(&line, tmp1.data, tmp1.len);
                buf_lit(&line, ");");
            } else if (!strcmp(mn, "syscall") || !strcmp(mn, "sysenter") || !strcmp(mn, "int")) {
                buf_lit(&line, "syscall;");
                cond.valid = 0;
            } else if (!strcmp(mn, "ud2")) {
                buf_lit(&line, "__builtin_trap();");
            } else {
                /* Preserve unknown/unsupported instructions as explicit asm. */
                buf_lit(&line, "asm(\"");
                for (size_t k = 0; ri->mnemonic[k]; ++k) {
                    char ch = ri->mnemonic[k];
                    if (ch == '"' || ch == '\\') buf_ch(&line, '\\');
                    buf_ch(&line, ch);
                }
                if (ri->operands[0]) {
                    buf_ch(&line, ' ');
                    for (size_t k = 0; ri->operands[k]; ++k) {
                        char ch = ri->operands[k];
                        if (ch == '"' || ch == '\\') buf_ch(&line, '\\');
                        buf_ch(&line, ch);
                    }
                }
                buf_lit(&line, "\");");
            }
            if (line.len == 0) {
                /* Instruction was elided but may still have affected flags. */
                continue;
            }
            if (!dec_emit_stmt(out, ri->va, &line, &first_line, &nlines, max_lines)) {
                truncated = 1;
                break;
            }
        }
        /* Explicit fallthrough edge when the next sorted block differs. */
        if (!truncated && block->succ_count > 0 && bi + 1 < cfg.nblocks) {
            for (uint8_t e = 0; e < block->succ_count; ++e) {
                if (block->succ_kind[e] == 1
                    && block->succ_va[e] != cfg.blocks[bi + 1].start) {
                    buf_reset(&line);
                    buf_lit(&line, "goto ");
                    dec_label(&line, block->succ_va[e]);
                    line.data[line.len - 1] = ';';
                    if (!dec_emit_stmt(out, block->end, &line, &first_line, &nlines, max_lines)) {
                        truncated = 1;
                        break;
                    }
                    break;
                }
            }
        }
    }
    buf_ch(out, ']');
    buf_key(out, "stop_reason", &first);
    if (truncated)
        buf_json_cstr(out, "line_limit", 10);
    else
        buf_json_cstr(out, cfg.stop_reason, strlen(cfg.stop_reason));
    buf_bool_field(out, "truncated", truncated, &first);
    buf_ch(out, '}');
    free(line.data);
    free(tmp1.data);
    free(tmp2.data);
    free(condb.data);
    cfg_free(&cfg);
    memset(dec_alias_name, 0, sizeof dec_alias_name);
    memset(dec_alias_struct, 0, sizeof dec_alias_struct);
    return AN_OK;
}

/* Dispatcher                                                                */

static int finish_output(uint8_t *out, size_t out_cap, int32_t *result)
{
    if (g_out.failed)
        return AN_ERR_OOM;
    if ((uint64_t)g_out.len > 0x7fffffffu)
        return AN_ERR_OOM;
    if (out_cap == 0) {
        rex_native_ptr = g_out.data;
        rex_native_len = g_out.len;
    } else {
        if (g_out.len > out_cap)
            return AN_ERR_OOM;
        if (g_out.len)
            memcpy(out, g_out.data, g_out.len);
    }
    *result = (int32_t)g_out.len;
    return AN_OK;
}

int32_t rex_analysis_query(const uint8_t *op, size_t op_len,
                           const uint8_t *path, size_t path_len,
                           uint64_t a, uint64_t b, uint64_t c,
                           const uint8_t *name, size_t name_len,
                           uint8_t *out, size_t out_cap)
{
    if (!op || op_len == 0)
        return AN_ERR_ARGS;
    int raw_ok = (op_len == 8 && memcmp(op, "wstrings", 8) == 0)
        || (op_len == 6 && memcmp(op, "search", 6) == 0 && (a == 0 || a == 2));
    int rc = raw_ok ? analysis_open_mode(path, path_len, 0)
                    : analysis_open(path, path_len);
    if (rc != AN_OK)
        return rc;
    buf_reset(&g_out);
    int32_t result = 0;
    if (op_len == 7 && memcmp(op, "summary", 7) == 0) {
        emit_summary_v2(&g_out);
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 7 && memcmp(op, "dynamic", 7) == 0) {
        emit_dynamic(&g_out);
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 5 && memcmp(op, "notes", 5) == 0) {
        emit_notes_query(&g_out);
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 6 && memcmp(op, "relocs", 6) == 0) {
        uint64_t cursor = a, limit = b ? b : 256;
        if (limit > AN_MAX_PAGE)
            return AN_ERR_ARGS;
        buf_lit(&g_out, "{\"schema_version\":1,\"items\":[");
        uint64_t rows = 0, next = 0;
        int has_next = 0;
        rc = emit_relocations(&g_out, cursor, limit, &rows, &next, &has_next);
        if (rc != AN_OK)
            return rc;
        buf_lit(&g_out, "],\"stop_reason\":");
        buf_ch(&g_out, '"');
        buf_lit(&g_out, has_next ? "page_limit" : "end");
        buf_ch(&g_out, '"');
        if (has_next) {
            buf_lit(&g_out, ",\"next_cursor\":\"");
            buf_hex(&g_out, next);
            buf_ch(&g_out, '"');
        }
        buf_ch(&g_out, '}');
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 5 && memcmp(op, "funcs", 5) == 0) {
        rc = emit_funcs_query(&g_out, a, b ? b : 64, name, name_len);
        if (rc != AN_OK)
            return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 4 && memcmp(op, "func", 4) == 0) {
        rc = emit_func_query(&g_out, a, c != 0);
        if (rc != AN_OK)
            return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 3 && memcmp(op, "cfg", 3) == 0) {
        rc = emit_func_query(&g_out, a, 1);
        if (rc != AN_OK)
            return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 9 && memcmp(op, "callgraph", 9) == 0) {
        rc = emit_callgraph_query(&g_out, a, b ? b : 1, c ? c : 256);
        if (rc != AN_OK)
            return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 4 && memcmp(op, "refs", 4) == 0) {
        rc = emit_refs_query(&g_out, a, b, c ? c : 64);
        if (rc != AN_OK)
            return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 8 && memcmp(op, "segments", 8) == 0) {
        emit_segments_query(&g_out);
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 5 && memcmp(op, "bytes", 5) == 0) {
        rc = emit_bytes_query(&g_out, a, b, c);
        if (rc != AN_OK)
            return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 3 && memcmp(op, "plt", 3) == 0) {
        rc = emit_plt_query(&g_out, a, b ? b : 64);
        if (rc != AN_OK)
            return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 6 && memcmp(op, "search", 6) == 0) {
        rc = emit_search_query(&g_out, a, b, c ? c : 32, name, name_len);
        if (rc != AN_OK)
            return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 4 && memcmp(op, "line", 4) == 0) {
        rc = emit_line_query(&g_out, a);
        if (rc != AN_OK)
            return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 9 && memcmp(op, "decompile", 9) == 0) {
        rc = emit_decompile_query(&g_out, a);
        if (rc != AN_OK)
            return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 8 && memcmp(op, "wstrings", 8) == 0) {
        rc = emit_wstrings_query(&g_out, a, b ? b : 256);
        if (rc != AN_OK)
            return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 5 && memcmp(op, "dwarf", 5) == 0) {
        rc = emit_dwarf_query(&g_out, a, b ? b : 64, name, name_len);
        if (rc != AN_OK)
            return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    return AN_ERR_QUERY;
}
