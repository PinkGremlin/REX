#define _GNU_SOURCE
#include "../rex_common.h"
#include <capstone/capstone.h>
#include <errno.h>

static inline int insn_has_group(const cs_insn *ci, unsigned group)
{
    if (!ci->detail)
        return 0;
    const cs_detail *d = ci->detail;
    for (uint8_t i = 0; i < d->groups_count; ++i)
        if (d->groups[i] == group)
            return 1;
    return 0;
}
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

static void buf_i64_field(Buf *b, const char *key, int64_t v, int *first)
{
    buf_key(b, key, first);
    buf_i64(b, v);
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
    uint64_t low;
    uint64_t high;
} RexRange;

typedef struct {
    uint64_t low;
    uint64_t high;
    const uint8_t *expr;
    size_t expr_len;
    uint64_t addr;
    uint8_t has_expr;
    uint8_t has_addr;
} RexDwarfLoc;

typedef struct {
    const uint8_t *name;
    size_t name_len;
    uint64_t die_off;
    uint64_t type_off;
    uint64_t offset_bits;
    int64_t const_value;
    const uint8_t *loc;
    size_t loc_len;
    uint64_t loc_addr;
    uint64_t origin_off;
    RexDwarfLoc *locs;
    size_t nlocs, caplocs;
    uint8_t has_type;
    uint8_t has_offset;
    uint8_t has_const;
    uint8_t is_enumerator;
    uint8_t has_loc;
    uint8_t has_loc_addr;
    uint8_t has_origin;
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
    uint64_t call_file;
    uint64_t call_line;
    uint64_t call_column;
    uint64_t parent_off;
    uint8_t has_call_file;
    uint8_t has_call_line;
    uint8_t has_call_column;
    uint8_t has_parent;
    RexRange *ranges;
    size_t nranges, capranges;
    RexDwarfLoc *locs;
    size_t nlocs, caplocs;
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
    FUNC_SRC_GAP = 128,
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
    int ph_disjoint;
    int vtf_cache_valid;
    uint32_t vtf_cache_idx;
    int sec_loaded;
    int sec_valid;
    struct { uint64_t addr; uint64_t size; } exec_ranges[32];
    int exec_range_count;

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
    int funcs_expanded;
    int base_func_count_set;
    size_t base_func_count;
    uint64_t *call_starts;
    size_t ncall_starts, capcall_starts;
    int call_starts_loaded;
    csh cfg_handle;
    cs_insn *cfg_insn;
    int cfg_ready;
    csh scan_handle;
    cs_insn *scan_insn;
    int scan_ready;
    void *fn_cache_map;
    size_t fn_cache_size;
    int fn_cache_fd;
    uint8_t *dbg_map;
    size_t dbg_size;
    RexSec *dbg_secs;
    uint32_t dbg_shnum;
    int dbg_checked;
    int dbg_valid;
} Analysis;

static Analysis G;

static void funcs_reset_seen(void);

static void debug_file_cleanup(void);

static void analysis_indirect_cache_reset(void);

static void analysis_reset_indexes(void)
{
    analysis_indirect_cache_reset();
    funcs_reset_seen();
    if (G.fn_cache_map) {
        munmap(G.fn_cache_map, G.fn_cache_size);
        if (G.fn_cache_fd >= 0)
            close(G.fn_cache_fd);
    }
    G.fn_cache_map = NULL;
    G.fn_cache_size = 0;
    G.fn_cache_fd = -1;
    debug_file_cleanup();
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
    for (size_t i = 0; i < G.ndtypes; ++i) {
        for (size_t mi = 0; mi < G.dtypes[i].nmembers; ++mi)
            free(G.dtypes[i].members[mi].locs);
        free(G.dtypes[i].members);
        free(G.dtypes[i].ranges);
        free(G.dtypes[i].locs);
    }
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
    G.funcs_expanded = 0;
    G.base_func_count_set = 0;
    G.base_func_count = 0;
    free(G.call_starts);
    G.call_starts = NULL;
    G.ncall_starts = 0;
    G.capcall_starts = 0;
    G.call_starts_loaded = 0;
    G.ph_loaded = 0;
    G.ph_valid = 0;
    G.ph_disjoint = 0;
    G.vtf_cache_valid = 0;
    G.vtf_cache_idx = 0;
    G.sec_loaded = 0;
    G.sec_valid = 0;
    G.exec_range_count = 0;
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
            /* Transitioning from a raw query (search/wstrings) to an ELF
               query on the same path must discard lazy state created while the
               raw query ran without ELF headers. */
            analysis_reset_indexes();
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
static int parse_sections_blob(const uint8_t *map, uint64_t size,
                               uint64_t shoff, uint16_t shentsize,
                               uint64_t shnum_in, uint64_t shstrndx_in,
                               RexSec **secs_out, uint32_t *shnum_out)
{
    if (shoff == 0 || shentsize != 64 || shoff > size)
        return 0;
    uint64_t shnum = shnum_in;
    if (shnum == 0) {
        if (shoff + 64 > size)
            return 0;
        shnum = rex_rd64(map + shoff + 32);
    }
    if (shnum == 0 || shnum > 0x100000u || shnum * 64 > size - shoff)
        return 0;
    uint64_t shstrndx = shstrndx_in;
    if (shstrndx == 0xffff) {
        if (shoff + 64 > size)
            return 0;
        shstrndx = rex_rd32(map + shoff + 40);
    }
    if (shstrndx >= shnum)
        shstrndx = 0;
    const uint8_t *headers = map + shoff;
    const uint8_t *shstr = NULL;
    uint64_t shstr_len = 0;
    if (shstrndx != 0) {
        const uint8_t *ss = headers + shstrndx * 64;
        uint64_t so = rex_rd64(ss + 24);
        uint64_t sl = rex_rd64(ss + 32);
        if (rex_rd32(ss + 4) == 3 && so <= size && sl <= size - so) {
            shstr = map + so;
            shstr_len = sl;
        }
    }
    RexSec *secs = calloc((size_t)shnum, sizeof *secs);
    if (!secs)
        return 0;
    for (uint64_t i = 0; i < shnum; ++i) {
        const uint8_t *sh = headers + i * 64;
        RexSec *sec = &secs[i];
        sec->name_off = rex_rd32(sh);
        sec->type = rex_rd32(sh + 4);
        sec->flags = rex_rd64(sh + 8);
        sec->addr = rex_rd64(sh + 16);
        sec->off = rex_rd64(sh + 24);
        sec->size = rex_rd64(sh + 32);
        sec->link = rex_rd32(sh + 40);
        sec->info = rex_rd32(sh + 44);
        sec->addralign = rex_rd64(sh + 48);
        sec->entsize = rex_rd64(sh + 56);
        sec->name = (const uint8_t *)"";
        sec->name_len = 0;
        if (shstr && sec->name_off < shstr_len) {
            const uint8_t *p = shstr + sec->name_off;
            uint64_t rest = shstr_len - sec->name_off;
            const uint8_t *nul = memchr(p, 0, (size_t)rest);
            size_t n = nul ? (size_t)(nul - p) : (size_t)rest;
            sec->name = p;
            sec->name_len = n;
        }
    }
    *secs_out = secs;
    *shnum_out = (uint32_t)shnum;
    return 1;
}

static void load_sections(void)
{
    if (G.sec_loaded)
        return;
    G.sec_loaded = 1;
    G.sec_valid = 0;
    RexSec *secs = NULL;
    uint32_t shnum = 0;
    if (!parse_sections_blob(G.map, G.size, G.e_shoff, G.e_shentsize,
                             G.e_shnum, G.e_shstrndx, &secs, &shnum))
        return;
    G.secs = secs;
    G.shnum = shnum;
    G.shstrndx = G.e_shstrndx;
    G.sec_valid = 1;
    int er = 0;
    for (uint32_t i = 0; i < shnum; ++i) {
        const RexSec *sc = &secs[i];
        if (!(sc->flags & 4) || sc->type == 8 || sc->size == 0)
            continue;
        if (er >= 32) { er = -1; break; }
        G.exec_ranges[er].addr = sc->addr;
        G.exec_ranges[er].size = sc->size;
        er++;
    }
    G.exec_range_count = er;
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

static uint32_t debuglink_crc32(const uint8_t *p, size_t n)
{
    static uint32_t table[256];
    static int have_table = 0;
    if (!have_table) {
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k)
                c = (c & 1) ? (0xedb88320u ^ (c >> 1)) : (c >> 1);
            table[i] = c;
        }
        have_table = 1;
    }
    uint32_t crc = 0xffffffffu;
    for (size_t i = 0; i < n; ++i)
        crc = table[(crc ^ p[i]) & 0xffu] ^ (crc >> 8);
    return crc ^ 0xffffffffu;
}

static void debug_file_cleanup(void)
{
    if (G.dbg_map && G.dbg_size)
        munmap(G.dbg_map, G.dbg_size);
    G.dbg_map = NULL;
    G.dbg_size = 0;
    free(G.dbg_secs);
    G.dbg_secs = NULL;
    G.dbg_shnum = 0;
    G.dbg_checked = 0;
    G.dbg_valid = 0;
}

static int debug_candidate_path(char *out, size_t cap, const char *dir,
                                size_t dir_len, const char *mid,
                                const char *name)
{
    size_t ml = strlen(mid), nl = strlen(name);
    if (dir_len + ml + nl + 2 >= cap)
        return 0;
    memcpy(out, dir, dir_len);
    out[dir_len] = '/';
    memcpy(out + dir_len + 1, mid, ml);
    memcpy(out + dir_len + 1 + ml, name, nl);
    out[dir_len + 1 + ml + nl] = 0;
    return 1;
}

static void ensure_debug_file(void)
{
    if (G.dbg_checked)
        return;
    G.dbg_checked = 1;
    G.dbg_valid = 0;
    load_sections();
    const RexSec *ds = find_section_name(".gnu_debuglink");
    if (!ds || ds->size < 5 || ds->off > G.size || ds->size > G.size - ds->off)
        return;
    const uint8_t *p = G.map + ds->off;
    size_t sz = (size_t)ds->size;
    const uint8_t *nul = memchr(p, 0, sz);
    if (!nul)
        return;
    size_t name_len = (size_t)(nul - p);
    if (name_len == 0 || name_len > 512)
        return;
    char name[513];
    memcpy(name, p, name_len);
    name[name_len] = 0;
    size_t crc_off = (name_len + 1 + 3) & ~(size_t)3;
    if (crc_off + 4 > sz)
        return;
    uint32_t want_crc = rex_rd32(p + crc_off);
    char dir[4096];
    size_t dir_len = 0;
    for (size_t i = 0; i < G.path_len && G.path[i]; ++i) {
        if (G.path[i] == '/')
            dir_len = i;
    }
    if (G.path_len == 0 || G.path[0] != '/')
        return;
    if (dir_len == 0)
        dir_len = 1;
    if (dir_len >= sizeof dir)
        return;
    memcpy(dir, G.path, dir_len);
    dir[dir_len] = 0;
    char candidate[4096];
    for (int attempt = 0; attempt < 3; ++attempt) {
        if (attempt == 0) {
            if (!debug_candidate_path(candidate, sizeof candidate, dir, dir_len, "", name))
                continue;
        } else if (attempt == 1) {
            if (!debug_candidate_path(candidate, sizeof candidate, dir, dir_len, ".debug/", name))
                continue;
        } else {
            const char *prefix = "/usr/lib/debug";
            size_t pl = strlen(prefix);
            if (pl + dir_len + 1 + name_len + 2 >= sizeof candidate)
                continue;
            memcpy(candidate, prefix, pl);
            memcpy(candidate + pl, dir, dir_len);
            size_t at = pl + dir_len;
            if (dir_len == 0 || dir[dir_len - 1] != '/')
                candidate[at++] = '/';
            memcpy(candidate + at, name, name_len);
            candidate[at + name_len] = 0;
        }
        int fd = open(candidate, O_RDONLY | O_CLOEXEC);
        if (fd < 0)
            continue;
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
            close(fd);
            continue;
        }
        size_t fsz = (size_t)st.st_size;
        const uint8_t *map = mmap(NULL, fsz, PROT_READ, MAP_PRIVATE, fd, 0);
        close(fd);
        if (map == MAP_FAILED)
            continue;
        if (want_crc && debuglink_crc32(map, fsz) != want_crc) {
            munmap((void *)map, fsz);
            continue;
        }
        if (fsz < 64 || map[0] != 0x7f || map[1] != 'E' || map[2] != 'L' || map[3] != 'F'
            || map[4] != 2 || map[5] != 1 || rex_rd16(map + 18) != 62) {
            munmap((void *)map, fsz);
            continue;
        }
        RexSec *secs = NULL;
        uint32_t shnum = 0;
        if (!parse_sections_blob(map, fsz, rex_rd64(map + 40), rex_rd16(map + 58),
                                 rex_rd16(map + 60), rex_rd16(map + 62),
                                 &secs, &shnum)) {
            munmap((void *)map, fsz);
            continue;
        }
        G.dbg_map = (uint8_t *)map;
        G.dbg_size = fsz;
        G.dbg_secs = secs;
        G.dbg_shnum = shnum;
        G.dbg_valid = 1;
        return;
    }
}

typedef struct {
    const uint8_t *data;
    size_t size;
    uint64_t file_off;
} DbgBlob;

static int dbg_section(const char *name, DbgBlob *out)
{
    const RexSec *s = find_section_name(name);
    if (s && s->size && s->off <= G.size && s->size <= G.size - s->off) {
        out->data = G.map + s->off;
        out->size = (size_t)s->size;
        out->file_off = s->off;
        return 1;
    }
    ensure_debug_file();
    if (G.dbg_valid && G.dbg_secs) {
        for (uint32_t i = 0; i < G.dbg_shnum; ++i) {
            const RexSec *d = &G.dbg_secs[i];
            if (sec_name_eq(d, name) && d->size
                && d->off <= G.dbg_size && d->size <= G.dbg_size - d->off) {
                out->data = G.dbg_map + d->off;
                out->size = (size_t)d->size;
                out->file_off = d->off;
                return 1;
            }
        }
    }
    return 0;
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
    if (!G.mapped)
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
    G.ph_disjoint = 1;
    G.vtf_cache_valid = 0;
    for (uint64_t i = 0; i < phnum && G.ph_disjoint; ++i) {
        if (ph[i].type != 1 || ph[i].filesz == 0)
            continue;
        if (ph[i].filesz > UINT64_MAX - ph[i].vaddr) {
            G.ph_disjoint = 0;
            break;
        }
        uint64_t a0 = ph[i].vaddr, a1 = ph[i].vaddr + ph[i].filesz;
        for (uint64_t j = i + 1; j < phnum; ++j) {
            if (ph[j].type != 1 || ph[j].filesz == 0)
                continue;
            if (ph[j].filesz > UINT64_MAX - ph[j].vaddr) {
                G.ph_disjoint = 0;
                break;
            }
            uint64_t b0 = ph[j].vaddr, b1 = ph[j].vaddr + ph[j].filesz;
            if (a0 < b1 && b0 < a1) {
                G.ph_disjoint = 0;
                break;
            }
        }
    }
}

/* Map a virtual address to an unambiguous file-backed range. */
static int va_to_file_slow(uint64_t va, uint64_t *off_out, uint64_t *avail_out);

static inline int va_to_file(uint64_t va, uint64_t *off_out, uint64_t *avail_out)
{
    if (G.ph_loaded && G.ph_valid && G.ph_disjoint && G.vtf_cache_valid) {
        const RexPhdr *p = &G.phdrs[G.vtf_cache_idx];
        if (va >= p->vaddr && va - p->vaddr < p->filesz) {
            uint64_t rel = va - p->vaddr;
            if (off_out) *off_out = p->off + rel;
            if (avail_out) *avail_out = p->filesz - rel;
            return 1;
        }
    }
    return va_to_file_slow(va, off_out, avail_out);
}

static int va_to_file_slow(uint64_t va, uint64_t *off_out, uint64_t *avail_out)
{
    load_phdrs();
    if (G.ph_valid) {
        int found = 0;
        int found_idx = -1;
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
                found_idx = (int)i;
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
            if (G.ph_disjoint && found_idx >= 0) {
                G.vtf_cache_idx = (uint32_t)found_idx;
                G.vtf_cache_valid = 1;
            }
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

