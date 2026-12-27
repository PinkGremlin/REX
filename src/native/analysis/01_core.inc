#include <pthread.h>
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
    AN_ERR_STALE = -15,
    AN_ERR_EXISTS = -16,
    AN_ERR_PATCH = -17,
    AN_ERR_FORMAT = -18,
    AN_ERR_UNSUPPORTED_FORMAT = -19,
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
    const uint8_t *lib;
    size_t lib_len;
} GotRel;

typedef struct {
    uint64_t va;
    const uint8_t *name;
    size_t name_len;
} RexPeSym;

/* Unified import-slot model: PE IAT/delay IAT, ELF GOT/PLT/dynsym and
   Mach-O bind/GOT/indirect entries. Slots are addressable by refs/callers. */
enum {
    IMP_SRC_UNKNOWN = 0,
    IMP_SRC_PE_IAT,
    IMP_SRC_PE_DELAY,
    IMP_SRC_ELF_GOT,
    IMP_SRC_ELF_PLT,
    IMP_SRC_ELF_DYNSYM,
    IMP_SRC_MACHO_BIND,
    IMP_SRC_MACHO_LAZY_BIND,
    IMP_SRC_MACHO_WEAK_BIND,
    IMP_SRC_MACHO_GOT,
    IMP_SRC_MACHO_STUB,
};

typedef struct {
    uint64_t va;
    uint64_t stub;
    uint64_t rva;
    const uint8_t *name;
    size_t name_len;
    const uint8_t *library;
    size_t library_len;
    uint32_t ordinal;
    uint32_t hint;
    uint8_t has_va;
    uint8_t has_stub;
    uint8_t has_ordinal;
    uint8_t has_hint;
    uint8_t source;
} RexImportSlot;

enum {
    IMAGE_FMT_NONE = 0,
    IMAGE_FMT_ELF = 1,
    IMAGE_FMT_PE = 2,
    IMAGE_FMT_MACHO = 3,
};

enum {
    FUNC_SRC_SYMBOL = 1,
    FUNC_SRC_EH_FRAME = 2,
    FUNC_SRC_ENTRY = 4,
    FUNC_SRC_INIT_ARRAY = 8,
    FUNC_SRC_PLT = 16,
    FUNC_SRC_CALL = 32,
    FUNC_SRC_ADDR = 64,
    FUNC_SRC_GAP = 128,
    FUNC_SRC_RELOC = 256,
    FUNC_SRC_DATA = 512,
    FUNC_SRC_VTABLE = 1024,
    FUNC_SRC_GO = 2048,
    FUNC_SRC_PDATA = 4096,
    FUNC_SRC_FUNCSTARTS = 8192,
};

typedef struct {
    char key[96];
    uint8_t *data;
    size_t size;
} RexDecompSec;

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
    int image_format;
    int elf_class;
    int arch;
    int thumb_entry;
    uint64_t pe_image_base;
    uint64_t pe_image_size;
    uint32_t pe_data_dir[16][2];
    uint32_t pe_ndirs;
    char pe_sec_names[512 * 17];
    RexPeSym *pe_exports;
    size_t npe_exports, cappe_exports;
    int pe_exports_loaded;
    int coff_object;
    uint64_t coff_secoff, coff_symoff;
    uint32_t coff_nsyms;
    char *coff_arena;
    size_t coff_arena_len, coff_arena_cap;
    uint64_t *macho_func_starts;
    size_t nmacho_func_starts, capmacho_func_starts;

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
    RexImportSlot *import_slots;
    size_t nimport_slots, cap_import_slots;
    int import_slots_loaded;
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
    /* Multi-evidence discovery diagnostics (persisted in the function cache). */
    uint64_t disc_reloc_targets;
    uint64_t disc_data_targets;
    uint64_t disc_vtable_targets;
    uint64_t disc_go_functions;
    uint64_t disc_gap_functions;
    uint64_t disc_tail_targets;
    uint64_t disc_data_bytes;
    uint64_t disc_evidence_candidates;
    int disc_data_limited;
    csh cfg_handle;
    cs_insn *cfg_insn;
    int cfg_ready;
    int cfg_want_thumb;
    int cfg_loaded_arch;
    int cfg_loaded_thumb;
    csh scan_handle;
    cs_insn *scan_insn;
    int scan_ready;
    int scan_want_thumb;
    int scan_loaded_arch;
    int scan_loaded_thumb;
    void *fn_cache_map;
    size_t fn_cache_size;
    int fn_cache_fd;
    uint8_t *dbg_map;
    size_t dbg_size;
    RexSec *dbg_secs;
    uint32_t dbg_shnum;
    int dbg_checked;
    int dbg_valid;
    RexDecompSec *decomp_secs;
    size_t ndecomp, capdecomp;
    uint8_t *dbg_alt_map;
    size_t dbg_alt_size;
    RexSec *dbg_alt_secs;
    uint32_t dbg_alt_shnum;
    int dbg_alt_checked;
    int dbg_alt_valid;
    char dbg_alt_name[512];
    uint8_t *dwo_map;
    size_t dwo_size;
    RexSec *dwo_secs;
    uint32_t dwo_shnum;
    int dwo_checked;
    int dwo_valid;
    char dwo_name[1024];
} Analysis;

static Analysis G;
static uint64_t g_deadline_ms;

/* ELF symbol-table layout helpers: ELF32 uses 16-byte entries, ELF64 uses
   24-byte entries. Values remain 64-bit internally so shared analysis code
   does not need architecture-specific copies. */
static inline uint32_t elf_sym_entsize(void)
{
    return G.elf_class == 1 ? 16u : 24u;
}

static inline uint32_t elf_sym_name(const uint8_t *p)
{
    return rex_rd32(p);
}

static inline uint64_t elf_sym_value(const uint8_t *p)
{
    return G.elf_class == 1 ? rex_rd32(p + 4) : rex_rd64(p + 8);
}

static inline uint64_t elf_sym_size(const uint8_t *p)
{
    return G.elf_class == 1 ? rex_rd32(p + 8) : rex_rd64(p + 16);
}

static inline uint8_t elf_sym_info(const uint8_t *p)
{
    return G.elf_class == 1 ? p[12] : p[4];
}

static inline uint8_t elf_sym_other(const uint8_t *p)
{
    return G.elf_class == 1 ? p[13] : p[5];
}

static inline uint16_t elf_sym_shndx(const uint8_t *p)
{
    return G.elf_class == 1 ? rex_rd16(p + 14) : rex_rd16(p + 6);
}
static uint64_t g_timeout_ms;
static int g_timed_out;
static int g_threads = 1;

static uint64_t analysis_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

static void analysis_set_timeout(uint64_t ms)
{
    g_timed_out = 0;
    g_timeout_ms = ms;
    g_deadline_ms = ms ? analysis_now_ms() + ms : 0;
}

static int analysis_time_exceeded(void)
{
    if (!g_timeout_ms) return 0;
    if (analysis_now_ms() < g_deadline_ms) return 0;
    g_timed_out = 1;
    return 1;
}

static void analysis_set_threads(uint64_t n)
{
    if (n == 0) {
        const char *env = getenv("REX_THREADS");
        n = env && *env ? strtoull(env, NULL, 10) : 1;
    }
    if (n < 1 || n > 8) n = n < 1 ? 1 : 8;
    g_threads = (int)n;
}

static void funcs_reset_seen(void);
static void arm_map_reset(void);

static void debug_file_cleanup(void);

static void analysis_indirect_cache_reset(void);

static void analysis_reset_indexes(void)
{
    arm_map_reset();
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
    free(G.import_slots);
    G.import_slots = NULL;
    G.nimport_slots = 0;
    G.cap_import_slots = 0;
    G.import_slots_loaded = 0;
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
    G.disc_reloc_targets = 0;
    G.disc_data_targets = 0;
    G.disc_vtable_targets = 0;
    G.disc_go_functions = 0;
    G.disc_gap_functions = 0;
    G.disc_tail_targets = 0;
    G.disc_data_bytes = 0;
    G.disc_evidence_candidates = 0;
    G.disc_data_limited = 0;
    G.ph_loaded = 0;
    G.ph_valid = 0;
    G.ph_disjoint = 0;
    G.vtf_cache_valid = 0;
    G.vtf_cache_idx = 0;
    G.sec_loaded = 0;
    G.sec_valid = 0;
    G.exec_range_count = 0;
    G.image_format = IMAGE_FMT_NONE;
    G.elf_class = 0;
    G.arch = REX_ARCH_UNKNOWN;
    G.thumb_entry = 0;
    G.cfg_want_thumb = 0;
    G.scan_want_thumb = 0;
    G.cfg_loaded_arch = 0;
    G.scan_loaded_arch = 0;
    free(G.pe_exports);
    G.pe_exports = NULL;
    G.npe_exports = 0;
    G.cappe_exports = 0;
    G.pe_exports_loaded = 0;
    free(G.coff_arena);
    G.coff_arena = NULL;
    G.coff_arena_len = 0;
    G.coff_arena_cap = 0;
    G.coff_object = 0;
    G.coff_secoff = 0;
    G.coff_symoff = 0;
    G.coff_nsyms = 0;
    free(G.macho_func_starts);
    G.macho_func_starts = NULL;
    G.nmacho_func_starts = 0;
    G.capmacho_func_starts = 0;
    G.pe_image_base = 0;
    G.pe_image_size = 0;
    G.pe_ndirs = 0;
    memset(G.pe_data_dir, 0, sizeof G.pe_data_dir);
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

static int pe_try_open_image(const uint8_t *map, uint64_t size);
static int macho_try_open_image(const uint8_t *map, uint64_t size);
static int coff_try_open_image(const uint8_t *map, uint64_t size);
static int coff_reloc_target(uint64_t insn_va, uint64_t field_va, uint64_t *out);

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
                int pe_open = pe_try_open_image(map, size);
                if (pe_open > 0) {
                    G.image_format = IMAGE_FMT_PE;
                    G.mapped = 1;
                    return AN_OK;
                }
                if (pe_open < 0) {
                    analysis_reset_indexes();
                    G.mapped = 0;
                    return pe_open;
                }
                int macho_open = macho_try_open_image(map, size);
                if (macho_open > 0) {
                    G.image_format = IMAGE_FMT_MACHO;
                    G.mapped = 1;
                    return AN_OK;
                }
                if (macho_open < 0) {
                    analysis_reset_indexes();
                    G.mapped = 0;
                    return macho_open;
                }
                int coff_open = coff_try_open_image(map, size);
                if (coff_open > 0) {
                    G.image_format = IMAGE_FMT_PE;
                    G.mapped = 1;
                    return AN_OK;
                }
                if (coff_open < 0) {
                    analysis_reset_indexes();
                    G.mapped = 0;
                    return coff_open;
                }
                analysis_reset_indexes();
                G.mapped = 0;
                return header == -4 ? AN_ERR_TRUNCATED :
                       header == -5 ? AN_ERR_NOT_ELF :
                       header == -6 ? AN_ERR_UNSUPPORTED :
                       header == -7 ? AN_ERR_HEADER : AN_ERR_UNSUPPORTED;
            }
            const uint8_t *h = map;
            RexElfHdr eh;
            int ehp = rex_parse_elf_header(h, size, &eh);
            if (ehp != 0) {
                analysis_reset_indexes();
                G.mapped = 0;
                return ehp == -4 ? AN_ERR_TRUNCATED :
                       ehp == -5 ? AN_ERR_NOT_ELF :
                       ehp == -6 ? AN_ERR_UNSUPPORTED :
                       ehp == -7 ? AN_ERR_HEADER : AN_ERR_UNSUPPORTED;
            }
            G.image_format = IMAGE_FMT_ELF;
            G.elf_class = eh.elf_class;
            G.arch = eh.arch;
            G.e_type = eh.type;
            G.e_machine = eh.machine;
            G.e_entry = eh.entry;
            if (eh.arch == REX_ARCH_ARM && (eh.entry & 1))
                G.e_entry &= ~1ull;
            G.e_phoff = eh.phoff;
            G.e_shoff = eh.shoff;
            G.e_phentsize = eh.phentsize;
            G.e_phnum = eh.phnum;
            G.e_shentsize = eh.shentsize;
            G.e_shnum = eh.shnum;
            G.e_shstrndx = eh.shstrndx;
            G.phnum = G.e_phnum;
            G.shnum = G.e_shnum;
            G.shstrndx = G.e_shstrndx;
            G.thumb_entry = G.arch == REX_ARCH_ARM && (eh.entry & 1);
            G.cfg_want_thumb = G.thumb_entry;
            G.scan_want_thumb = G.thumb_entry;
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
    int cls = (map && size >= 16 && map[0] == 0x7f && map[1] == 'E'
               && map[2] == 'L' && map[3] == 'F') ? map[4] : 2;
    if (cls != 1 && cls != 2)
        return 0;
    size_t eh_ent = cls == 2 ? 64 : 40;
    if (shoff == 0 || shentsize != eh_ent || shoff > size)
        return 0;
    uint64_t shnum = shnum_in;
    if (shnum == 0) {
        if (shoff + eh_ent > size)
            return 0;
        shnum = cls == 2 ? rex_rd64(map + shoff + 32) : rex_rd32(map + shoff + 20);
    }
    if (shnum == 0 || shnum > 0x100000u || shnum * eh_ent > size - shoff)
        return 0;
    uint64_t shstrndx = shstrndx_in;
    if (shstrndx == 0xffff) {
        if (shoff + eh_ent > size)
            return 0;
        shstrndx = cls == 2 ? rex_rd32(map + shoff + 40)
                            : rex_rd32(map + shoff + 24);
    }
    if (shstrndx >= shnum)
        shstrndx = 0;
    const uint8_t *headers = map + shoff;
    const uint8_t *shstr = NULL;
    uint64_t shstr_len = 0;
    if (shstrndx != 0) {
        const uint8_t *ss = headers + shstrndx * eh_ent;
        uint64_t so = cls == 2 ? rex_rd64(ss + 24) : rex_rd32(ss + 16);
        uint64_t sl = cls == 2 ? rex_rd64(ss + 32) : rex_rd32(ss + 20);
        if (rex_rd32(ss + 4) == 3 && so <= size && sl <= size - so) {
            shstr = map + so;
            shstr_len = sl;
        }
    }
    RexSec *secs = calloc((size_t)shnum, sizeof *secs);
    if (!secs)
        return 0;
    for (uint64_t i = 0; i < shnum; ++i) {
        const uint8_t *sh = headers + i * eh_ent;
        RexSec *sec = &secs[i];
        sec->name_off = rex_rd32(sh);
        sec->type = rex_rd32(sh + 4);
        if (cls == 2) {
            sec->flags = rex_rd64(sh + 8);
            sec->addr = rex_rd64(sh + 16);
            sec->off = rex_rd64(sh + 24);
            sec->size = rex_rd64(sh + 32);
            sec->link = rex_rd32(sh + 40);
            sec->info = rex_rd32(sh + 44);
            sec->addralign = rex_rd64(sh + 48);
            sec->entsize = rex_rd64(sh + 56);
        } else {
            sec->flags = rex_rd32(sh + 8);
            sec->addr = rex_rd32(sh + 12);
            sec->off = rex_rd32(sh + 16);
            sec->size = rex_rd32(sh + 20);
            sec->link = rex_rd32(sh + 24);
            sec->info = rex_rd32(sh + 28);
            sec->addralign = rex_rd32(sh + 32);
            sec->entsize = rex_rd32(sh + 36);
        }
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

static void etrel_assign_section_addrs(RexSec *secs, uint32_t shnum)
{
    /* ET_REL sections have no virtual addresses. Assign deterministic
       synthetic bases so existing VA-based decode/mapping paths can address
       object sections without mutating the input file. */
    uint64_t cur = 0x10000000ull;
    for (uint32_t i = 0; i < shnum; ++i) {
        RexSec *s = &secs[i];
        if (!(s->flags & 2) || s->type == 0)
            continue;
        uint64_t align = s->addralign ? s->addralign : 16;
        if (align < 16) align = 16;
        if (align > 0x100000) align = 0x100000;
        cur = (cur + align - 1) & ~(align - 1);
        if (cur >= 0x70000000ull) break;
        s->addr = cur;
        if (s->size <= 0x70000000ull - cur)
            cur += s->size;
        if (s->size == 0) s->size = 0;
    }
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
    if (G.e_type == 1)
        etrel_assign_section_addrs(secs, shnum);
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

static char dbg_source_path[4096];
static char dbg_source_kind[32];

static void debug_file_cleanup(void)
{
    dbg_source_path[0] = 0;
    dbg_source_kind[0] = 0;
    if (G.dbg_map && G.dbg_size)
        munmap(G.dbg_map, G.dbg_size);
    G.dbg_map = NULL;
    G.dbg_size = 0;
    free(G.dbg_secs);
    G.dbg_secs = NULL;
    G.dbg_shnum = 0;
    G.dbg_checked = 0;
    G.dbg_valid = 0;
    for (size_t i = 0; i < G.ndecomp; ++i)
        free(G.decomp_secs[i].data);
    free(G.decomp_secs);
    G.decomp_secs = NULL;
    G.ndecomp = 0;
    G.capdecomp = 0;
    if (G.dbg_alt_map && G.dbg_alt_size)
        munmap(G.dbg_alt_map, G.dbg_alt_size);
    G.dbg_alt_map = NULL;
    G.dbg_alt_size = 0;
    free(G.dbg_alt_secs);
    G.dbg_alt_secs = NULL;
    G.dbg_alt_shnum = 0;
    G.dbg_alt_checked = 0;
    G.dbg_alt_valid = 0;
    G.dbg_alt_name[0] = 0;
    if (G.dwo_map && G.dwo_size)
        munmap(G.dwo_map, G.dwo_size);
    G.dwo_map = NULL;
    G.dwo_size = 0;
    free(G.dwo_secs);
    G.dwo_secs = NULL;
    G.dwo_shnum = 0;
    G.dwo_checked = 0;
    G.dwo_valid = 0;
    G.dwo_name[0] = 0;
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

static int debug_mmap_elf(const char *candidate, uint64_t max_size,
                          uint8_t **map_out, size_t *size_out,
                          RexSec **secs_out, uint32_t *shnum_out)
{
    int fd = open(candidate, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 64
        || (uint64_t)st.st_size > max_size) {
        close(fd);
        return 0;
    }
    size_t fsz = (size_t)st.st_size;
    const uint8_t *map = mmap(NULL, fsz, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED)
        return 0;
    if (map[0] != 0x7f || map[1] != 'E' || map[2] != 'L' || map[3] != 'F'
        || map[4] != 2 || map[5] != 1 || rex_rd16(map + 18) != 62) {
        munmap((void *)map, fsz);
        return 0;
    }
    RexSec *secs = NULL;
    uint32_t shnum = 0;
    if (!parse_sections_blob(map, fsz, rex_rd64(map + 40), rex_rd16(map + 58),
                             rex_rd16(map + 60), rex_rd16(map + 62),
                             &secs, &shnum)) {
        munmap((void *)map, fsz);
        return 0;
    }
    if (rex_rd16(map + 16) == 1)
        etrel_assign_section_addrs(secs, shnum);
    *map_out = (uint8_t *)map;
    *size_out = fsz;
    *secs_out = secs;
    *shnum_out = shnum;
    return 1;
}

static int debug_find_build_id(char hex[128])
{
    load_sections();
    if (!G.sec_valid || !G.secs)
        return 0;
    for (uint32_t i = 0; i < G.shnum; ++i) {
        const RexSec *s = &G.secs[i];
        if (s->type != 7 || s->size == 0 || s->off > G.size
            || s->size > G.size - s->off)
            continue;
        const uint8_t *p = G.map + s->off;
        uint64_t at = 0;
        while (at + 12 <= s->size) {
            uint32_t namesz = rex_rd32(p + at);
            uint32_t descsz = rex_rd32(p + at + 4);
            uint32_t type = rex_rd32(p + at + 8);
            uint64_t noff = at + 12;
            uint64_t doff = at + ((12 + (uint64_t)namesz + 3) & ~3ull);
            if (namesz > s->size || descsz > s->size || noff > s->size
                || namesz > s->size - noff || doff > s->size
                || descsz > s->size - doff)
                break;
            const uint8_t *owner = p + noff;
            size_t ol = namesz;
            while (ol && owner[ol - 1] == 0) ol--;
            if (ol == 3 && memcmp(owner, "GNU", 3) == 0 && type == 3
                && descsz > 0 && descsz <= 64) {
                static const char hx[] = "0123456789abcdef";
                for (uint32_t k = 0; k < descsz; ++k) {
                    hex[k * 2] = hx[p[doff + k] >> 4];
                    hex[k * 2 + 1] = hx[p[doff + k] & 15];
                }
                hex[descsz * 2] = 0;
                return 1;
            }
            at = doff + (((uint64_t)descsz + 3) & ~3ull);
        }
    }
    return 0;
}

static void try_buildid_debug(void)
{
    char hex[128];
    if (!debug_find_build_id(hex))
        return;
    const char *dir = getenv("REX_DEBUGINFOD_DIR");
    int optin = getenv("REX_DEBUGINFOD") != NULL || (dir && *dir);
    if (!optin)
        return;
    char candidate[4096];
    const char *dirs[2];
    int ndirs = 0;
    if (dir && *dir) dirs[ndirs++] = dir;
    dirs[ndirs++] = "/usr/lib/debug";
    for (int di = 0; di < ndirs; ++di) {
        snprintf(candidate, sizeof candidate, "%s/.build-id/%c%c/%s.debug",
                 dirs[di], hex[0], hex[1], hex + 2);
        if (debug_mmap_elf(candidate, 256ull << 20, &G.dbg_map, &G.dbg_size,
                           &G.dbg_secs, &G.dbg_shnum)) {
            G.dbg_valid = 1;
            snprintf(dbg_source_path, sizeof dbg_source_path, "%s", candidate);
            snprintf(dbg_source_kind, sizeof dbg_source_kind, "build_id");
            return;
        }
        snprintf(candidate, sizeof candidate, "%s/%c%c/%s.debug",
                 dirs[di], hex[0], hex[1], hex + 2);
        if (debug_mmap_elf(candidate, 256ull << 20, &G.dbg_map, &G.dbg_size,
                           &G.dbg_secs, &G.dbg_shnum)) {
            G.dbg_valid = 1;
            snprintf(dbg_source_path, sizeof dbg_source_path, "%s", candidate);
            snprintf(dbg_source_kind, sizeof dbg_source_kind, "build_id");
            return;
        }
    }
}

static void ensure_debug_file(void)
{
    if (G.dbg_checked)
        return;
    G.dbg_checked = 1;
    G.dbg_valid = 0;
    load_sections();
    const RexSec *ds = find_section_name(".gnu_debuglink");
    if (!ds || ds->size < 5 || ds->off > G.size || ds->size > G.size - ds->off) {
        try_buildid_debug();
        return;
    }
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
        if (rex_rd16(map + 16) == 1)
            etrel_assign_section_addrs(secs, shnum);
        G.dbg_map = (uint8_t *)map;
        G.dbg_size = fsz;
        G.dbg_secs = secs;
        G.dbg_shnum = shnum;
        G.dbg_valid = 1;
        snprintf(dbg_source_path, sizeof dbg_source_path, "%s", candidate);
        snprintf(dbg_source_kind, sizeof dbg_source_kind, "debuglink");
        return;
    }
    try_buildid_debug();
}

typedef struct {
    const uint8_t *data;
    size_t size;
    uint64_t file_off;
} DbgBlob;

static int etrel_sym_value(const uint8_t *map, size_t map_size,
                            const RexSec *secs, uint32_t shnum,
                            const RexSec *symsec, uint32_t sym_idx,
                            uint64_t *out)
{
    uint32_t syment = elf_sym_entsize();
    if (!symsec || symsec->entsize != syment || symsec->off > map_size
        || symsec->size > map_size - symsec->off)
        return 0;
    uint64_t n = symsec->size / syment;
    if (sym_idx >= n)
        return 0;
    const uint8_t *sp = map + symsec->off + (uint64_t)sym_idx * syment;
    uint16_t shndx = elf_sym_shndx(sp);
    uint64_t stval = elf_sym_value(sp);
    if (shndx == 0) {
        /* Undefined symbols have no final address in an object file. */
        *out = 0;
        return 1;
    }
    if (shndx == 0xfff1) { /* SHN_ABS */
        *out = stval;
        return 1;
    }
    if (shndx >= shnum)
        return 0;
    const RexSec *s = &secs[shndx];
    if (s->flags & 2) {
        if (stval > UINT64_MAX - s->addr)
            return 0;
        *out = s->addr + stval;
    } else {
        *out = stval;
    }
    return 1;
}

static void etrel_store_le(uint8_t *p, uint64_t v, unsigned width)
{
    for (unsigned i = 0; i < width; ++i)
        p[i] = (uint8_t)(v >> (i * 8));
}

static int64_t etrel_load_signed(const uint8_t *p, unsigned width)
{
    uint64_t v = 0;
    for (unsigned i = 0; i < width; ++i)
        v |= (uint64_t)p[i] << (i * 8);
    if (width == 8)
        return (int64_t)v;
    unsigned shift = 64 - width * 8;
    return (int64_t)(v << shift) >> shift;
}

/* Apply x86-64 REL/RELA relocations to a copy of an ET_REL section.  Debug
   sections in object files carry linker relocations; applying them lets the
   same DWARF readers see section-relative string offsets and synthetic
   allocated-section addresses. */
static int etrel_relocate_section_copy(const uint8_t *map, size_t map_size,
                                       const RexSec *secs, uint32_t shnum,
                                       uint32_t target_idx,
                                       const uint8_t *src, size_t src_sz,
                                       uint8_t **out, size_t *out_sz)
{
    if (!secs || target_idx >= shnum)
        return 0;
    const RexSec *target = &secs[target_idx];
    int have_relocs = 0;
    for (uint32_t si = 0; si < shnum; ++si) {
        const RexSec *rs = &secs[si];
        if ((rs->type == 4 || rs->type == 9) && rs->info == target_idx) {
            have_relocs = 1;
            break;
        }
    }
    if (!have_relocs)
        return 0;
    uint8_t *dst = malloc(src_sz ? src_sz : 1);
    if (!dst)
        return 0;
    if (src_sz)
        memcpy(dst, src, src_sz);
    uint64_t applied = 0;
    for (uint32_t si = 0; si < shnum; ++si) {
        const RexSec *rs = &secs[si];
        if ((rs->type != 4 && rs->type != 9) || rs->info != target_idx)
            continue;
        unsigned esz = G.elf_class == 1 ? (rs->type == 4 ? 12u : 8u)
                                        : (rs->type == 4 ? 24u : 16u);
        if (rs->entsize && rs->entsize != esz)
            continue;
        if (rs->off > map_size || rs->size > map_size - rs->off)
            continue;
        uint64_t count = rs->size / esz;
        if (count > 1000000)
            count = 1000000;
        const RexSec *symsec = rs->link < shnum ? &secs[rs->link] : NULL;
        if (!symsec || symsec->entsize != elf_sym_entsize())
            continue;
        for (uint64_t k = 0; k < count; ++k) {
            const uint8_t *ep = map + rs->off + k * esz;
            uint64_t roff = rex_rd64(ep + 0);
            uint64_t rinfo = rex_rd64(ep + 8);
            uint32_t sym_idx = (uint32_t)(rinfo >> 32);
            uint32_t rtype = (uint32_t)rinfo;
            uint64_t S = 0;
            if (!etrel_sym_value(map, map_size, secs, shnum, symsec,
                                 sym_idx, &S))
                continue;
            unsigned width = 0;
            int pc_rel = 0;
            switch (rtype) {
            case 1: width = 8; break;             /* R_X86_64_64 */
            case 2: case 4: width = 4; pc_rel = 1; break; /* PC32/PLT32 */
            case 10: case 11: width = 4; break;   /* 32/32S */
            case 12: width = 2; break;            /* 16 */
            case 13: width = 2; pc_rel = 1; break;
            case 14: width = 1; break;            /* 8 */
            case 15: width = 1; pc_rel = 1; break;
            default: continue;
            }
            if (roff > src_sz || width > src_sz - roff)
                continue;
            int64_t A = 0;
            if (rs->type == 4)
                A = (int64_t)rex_rd64(ep + 16);
            else
                A = etrel_load_signed(dst + roff, width);
            uint64_t value = S + (uint64_t)A;
            if (pc_rel) {
                uint64_t P = target->addr + roff;
                value -= P;
            }
            etrel_store_le(dst + roff, value, width);
            applied++;
        }
    }
    if (!applied) {
        free(dst);
        return 0;
    }
    *out = dst;
    *out_sz = src_sz;
    return 1;
}

/* Resolve a linker relocation covering an instruction immediate/displacement
   field in an ET_REL object. x86 encodes PC-relative displacements in a field
   at field_va; ARM/AArch64 relocations cover the instruction itself. */
static int etrel_rip_target(uint64_t insn_va, uint64_t field_va,
                            uint64_t next_va, uint64_t *out)
{
    if (G.e_type != 1 || field_va > next_va)
        return 0;
    load_sections();
    if (!G.sec_valid || !G.secs)
        return 0;
    int target_idx = -1;
    const RexSec *ts = NULL;
    for (uint32_t i = 0; i < G.shnum; ++i) {
        const RexSec *s = &G.secs[i];
        if (!(s->flags & 2) || !(s->flags & 4) || s->type == 8 || s->size == 0)
            continue;
        if (insn_va >= s->addr && insn_va - s->addr < s->size
            && field_va >= s->addr && field_va - s->addr < s->size) {
            target_idx = (int)i;
            ts = s;
            break;
        }
    }
    if (!ts || target_idx < 0)
        return 0;
    int is_x86 = G.arch == REX_ARCH_X86_64 || G.arch == REX_ARCH_X86_32;
    int is_arm = G.arch == REX_ARCH_ARM;
    int is_a64 = G.arch == REX_ARCH_AARCH64;
    if (!is_x86 && !is_arm && !is_a64)
        return 0;
    uint64_t roff_target = is_x86 ? field_va - ts->addr : insn_va - ts->addr;
    for (uint32_t ri = 0; ri < G.shnum; ++ri) {
        const RexSec *rs = &G.secs[ri];
        if ((rs->type != 4 && rs->type != 9) || (int)rs->info != target_idx)
            continue;
        int rela = rs->type == 4;
        unsigned esz = G.elf_class == 1 ? (rela ? 12u : 8u)
                                        : (rela ? 24u : 16u);
        if ((rs->entsize && rs->entsize != esz) || rs->off > G.size
            || rs->size > G.size - rs->off)
            continue;
        uint64_t count = rs->size / esz;
        if (count > 1000000) count = 1000000;
        const RexSec *symsec = rs->link < G.shnum ? &G.secs[rs->link] : NULL;
        if (!symsec || symsec->entsize != elf_sym_entsize())
            continue;
        for (uint64_t k = 0; k < count; ++k) {
            const uint8_t *ep = G.map + rs->off + k * esz;
            uint64_t roff = 0;
            uint32_t sym = 0, rtype = 0;
            int64_t expl_add = 0;
            if (G.elf_class == 1) {
                roff = rex_rd32(ep);
                uint32_t rinfo = rex_rd32(ep + 4);
                sym = rinfo >> 8;
                rtype = rinfo & 0xffu;
                if (rela) expl_add = (int32_t)rex_rd32(ep + 8);
            } else {
                roff = rex_rd64(ep);
                uint64_t rinfo = rex_rd64(ep + 8);
                sym = (uint32_t)(rinfo >> 32);
                rtype = (uint32_t)rinfo;
                if (rela) expl_add = (int64_t)rex_rd64(ep + 16);
            }
            if (roff != roff_target)
                continue;
            uint64_t S = 0;
            if (!etrel_sym_value(G.map, G.size, G.secs, G.shnum, symsec, sym, &S))
                continue;
            if (is_x86) {
                unsigned width = 0;
                int pc_rel = 0, is_abs = 0;
                if (G.arch == REX_ARCH_X86_64) {
                    switch (rtype) {
                    case 1: width = 8; is_abs = 1; break; /* R_X86_64_64 */
                    case 2: case 4: width = 4; pc_rel = 1; break; /* PC32/PLT32 */
                    case 10: case 11: width = 4; is_abs = 1; break; /* 32/32S */
                    case 12: width = 2; is_abs = 1; break;
                    case 13: width = 2; pc_rel = 1; break;
                    case 14: width = 1; is_abs = 1; break;
                    case 15: width = 1; pc_rel = 1; break;
                    default: continue;
                    }
                } else {
                    switch (rtype) {
                    case 1: width = 4; is_abs = 1; break; /* R_386_32 */
                    case 2: case 4: width = 4; pc_rel = 1; break; /* PC32/PLT32 */
                    case 10: width = 4; is_abs = 1; break; /* R_386_32PLT */
                    case 11: width = 2; is_abs = 1; break; /* R_386_16 */
                    case 12: width = 2; pc_rel = 1; break; /* R_386_PC16 */
                    case 13: width = 1; is_abs = 1; break; /* R_386_8 */
                    case 14: width = 1; pc_rel = 1; break; /* R_386_PC8 */
                    default: continue;
                    }
                }
                uint64_t rel_off = roff;
                if (rel_off > ts->size || width > ts->size - rel_off)
                    return 0;
                int64_t A = rela ? expl_add
                    : etrel_load_signed(G.map + ts->off + rel_off, width);
                uint64_t value = S + (uint64_t)A;
                if (pc_rel)
                    value += next_va - field_va;
                else
                    (void)is_abs;
                *out = value;
                return 1;
            }
            if (is_arm) {
                if (rtype != 1 && rtype != 10 && rtype != 27 && rtype != 28
                    && rtype != 29 && rtype != 30)
                    continue;
                /* Branch/call relocations target the symbol address. */
                *out = S + (uint64_t)expl_add;
                if ((G.arch == REX_ARCH_ARM) && (*out & 1))
                    *out &= ~1ull;
                return 1;
            }
            if (is_a64) {
                if (rtype != 282 && rtype != 283) /* JUMP26 / CALL26 */
                    continue;
                *out = S + (uint64_t)expl_add;
                return 1;
            }
        }
    }
    return 0;
}

/* Resolve a linker relocation covering an allocated data field in ET_REL.
   Returns the relocated value (PC-relative result for PC32 fields). */
static int etrel_resolve_field_value(uint64_t va, uint64_t *out)
{
    if (G.e_type != 1)
        return 0;
    load_sections();
    if (!G.sec_valid || !G.secs)
        return 0;
    for (uint32_t i = 0; i < G.shnum; ++i) {
        const RexSec *ts = &G.secs[i];
        if (!(ts->flags & 2) || ts->type == 8 || ts->size == 0
            || va < ts->addr || va - ts->addr >= ts->size)
            continue;
        uint64_t roff_target = va - ts->addr;
        for (uint32_t ri = 0; ri < G.shnum; ++ri) {
            const RexSec *rs = &G.secs[ri];
            if ((rs->type != 4 && rs->type != 9) || rs->info != i)
                continue;
            int rela = rs->type == 4;
            unsigned esz = G.elf_class == 1 ? (rela ? 12u : 8u)
                                            : (rela ? 24u : 16u);
            if ((rs->entsize && rs->entsize != esz) || rs->off > G.size
                || rs->size > G.size - rs->off)
                continue;
            uint64_t count = rs->size / esz;
            if (count > 1000000) count = 1000000;
            const RexSec *symsec = rs->link < G.shnum ? &G.secs[rs->link] : NULL;
            if (!symsec || symsec->entsize != elf_sym_entsize())
                continue;
            for (uint64_t k = 0; k < count; ++k) {
                const uint8_t *ep = G.map + rs->off + k * esz;
                uint64_t roff = 0;
                uint32_t sym = 0, rtype = 0;
                int64_t expl_add = 0;
                if (G.elf_class == 1) {
                    roff = rex_rd32(ep);
                    uint32_t rinfo = rex_rd32(ep + 4);
                    sym = rinfo >> 8;
                    rtype = rinfo & 0xffu;
                    if (rela) expl_add = (int32_t)rex_rd32(ep + 8);
                } else {
                    roff = rex_rd64(ep);
                    uint64_t rinfo = rex_rd64(ep + 8);
                    sym = (uint32_t)(rinfo >> 32);
                    rtype = (uint32_t)rinfo;
                    if (rela) expl_add = (int64_t)rex_rd64(ep + 16);
                }
                if (roff != roff_target)
                    continue;
                uint64_t S = 0;
                if (!etrel_sym_value(G.map, G.size, G.secs, G.shnum, symsec, sym, &S))
                    return 0;
                unsigned width = 4;
                int kind = 0; /* 0 abs, 1 pc-relative, 2 32-bit abs */
                if (G.arch == REX_ARCH_X86_64) {
                    if (rtype == 1) { width = 8; kind = 0; }
                    else if (rtype == 2 || rtype == 4) { width = 4; kind = 1; }
                    else if (rtype == 10 || rtype == 11) { width = 4; kind = 2; }
                    else return 0;
                } else if (G.arch == REX_ARCH_X86_32) {
                    if (rtype == 1) { width = 4; kind = 0; }
                    else if (rtype == 2 || rtype == 4) { width = 4; kind = 1; }
                    else return 0;
                } else if (G.arch == REX_ARCH_ARM) {
                    if (rtype == 2) { width = 4; kind = 0; } /* R_ARM_ABS32 */
                    else if (rtype == 3) { width = 4; kind = 1; } /* REL32 */
                    else return 0;
                } else if (G.arch == REX_ARCH_AARCH64) {
                    if (rtype == 257) { width = 8; kind = 0; } /* ABS64 */
                    else if (rtype == 258) { width = 4; kind = 0; } /* ABS32 */
                    else if (rtype == 260) { width = 4; kind = 1; } /* PREL32 */
                    else return 0;
                } else {
                    return 0;
                }
                int64_t A = 0;
                if (rela) {
                    A = expl_add;
                } else {
                    if (ts->off > G.size || ts->size > G.size - ts->off
                        || roff_target > ts->size - width)
                        return 0;
                    A = etrel_load_signed(G.map + ts->off + roff_target, width);
                }
                if (kind == 1)
                    *out = S + (uint64_t)A - va;
                else if (kind == 2)
                    *out = (uint32_t)(S + (uint64_t)A);
                else
                    *out = S + (uint64_t)A;
                return 1;
            }
        }
    }
    return 0;
}

static RexDecompSec *dbg_decomp_find(const char *key)
{
    for (size_t i = 0; i < G.ndecomp; ++i)
        if (strcmp(G.decomp_secs[i].key, key) == 0)
            return &G.decomp_secs[i];
    return NULL;
}

static int dbg_decomp_add(const char *key, uint8_t *data, size_t size,
                          DbgBlob *out)
{
    if (G.ndecomp == G.capdecomp) {
        size_t nc = G.capdecomp ? G.capdecomp * 2 : 8;
        RexDecompSec *next = realloc(G.decomp_secs, nc * sizeof *next);
        if (!next) { free(data); return 0; }
        G.decomp_secs = next;
        G.capdecomp = nc;
    }
    RexDecompSec *d = &G.decomp_secs[G.ndecomp++];
    snprintf(d->key, sizeof d->key, "%s", key);
    d->data = data;
    d->size = size;
    out->data = data;
    out->size = size;
    out->file_off = 0;
    return 1;
}

static int dbg_image_section(const uint8_t *map, size_t map_size,
                             const RexSec *secs, uint32_t shnum,
                             const char *prefix, const char *name,
                             const char *suffix, DbgBlob *out)
{
    if (!secs || !shnum)
        return 0;
    char full[256];
    snprintf(full, sizeof full, "%s%s", name, suffix ? suffix : "");
    const RexSec *s = NULL;
    uint32_t sec_idx = 0;
    for (uint32_t i = 0; i < shnum; ++i) {
        const RexSec *c = &secs[i];
        if (c->name_len == strlen(full) && memcmp(c->name, full, c->name_len) == 0) {
            s = c; sec_idx = i; break;
        }
    }
    if (!s && (!suffix || !suffix[0]) && strncmp(name, ".debug_", 7) == 0) {
        snprintf(full, sizeof full, ".zdebug_%s", name + 7);
        for (uint32_t i = 0; i < shnum; ++i) {
            const RexSec *c = &secs[i];
            if (c->name_len == strlen(full) && memcmp(c->name, full, c->name_len) == 0) {
                s = c; sec_idx = i; break;
            }
        }
    }
    if (!s || s->off > map_size || s->size > map_size - s->off)
        return 0;
    char key[96];
    snprintf(key, sizeof key, "%s%s", prefix, full);
    RexDecompSec *cached = dbg_decomp_find(key);
    if (cached) {
        out->data = cached->data;
        out->size = cached->size;
        out->file_off = 0;
        return 1;
    }
    const uint8_t *p = map + s->off;
    size_t sz = (size_t)s->size;
    uint8_t *dec = NULL;
    size_t declen = 0;
    int compressed = 0;
    if ((s->flags & 0x800u) && sz >= 24) {
        uint32_t ctype = rex_rd32(p);
        uint64_t csize = rex_rd64(p + 8);
        if (ctype == 2)
            return 0; /* zstd is bounded and reported unsupported */
        if (ctype != 1 || csize > (256ull << 20))
            return 0;
        if (!zlib_decompress(p + 24, sz - 24, (size_t)csize, 256ull << 20,
                             &dec, &declen))
            return 0;
        compressed = 1;
    } else if (sz >= 12 && p[0] == 'Z' && p[1] == 'L' && p[2] == 'I'
               && p[3] == 'B') {
        uint64_t csize = ((uint64_t)p[4] << 56) | ((uint64_t)p[5] << 48)
                       | ((uint64_t)p[6] << 40) | ((uint64_t)p[7] << 32)
                       | ((uint64_t)p[8] << 24) | ((uint64_t)p[9] << 16)
                       | ((uint64_t)p[10] << 8) | p[11];
        if (csize > (256ull << 20))
            return 0;
        if (!zlib_decompress(p + 12, sz - 12, (size_t)csize, 256ull << 20,
                             &dec, &declen))
            return 0;
        compressed = 1;
    }
    int relocatable = map_size >= 64 && map && map[0] == 0x7f
        && map[1] == 'E' && map[2] == 'L' && map[3] == 'F'
        && rex_rd16(map + 16) == 1;
    if (relocatable) {
        uint8_t *rel = NULL;
        size_t relsz = 0;
        if (etrel_relocate_section_copy(map, map_size, secs, shnum, sec_idx,
                                        compressed ? dec : p,
                                        compressed ? declen : sz,
                                        &rel, &relsz)) {
            free(dec);
            return dbg_decomp_add(key, rel, relsz, out);
        }
    }
    if (compressed)
        return dbg_decomp_add(key, dec, declen, out);
    out->data = p;
    out->size = sz;
    out->file_off = s->off;
    return 1;
}

static void ensure_alt_debug_file(void)
{
    if (G.dbg_alt_checked)
        return;
    G.dbg_alt_checked = 1;
    load_sections();
    const RexSec *as = find_section_name(".gnu_debugaltlink");
    const uint8_t *src_map = G.map;
    size_t src_size = (size_t)G.size;
    if (!as) {
        ensure_debug_file();
        if (G.dbg_valid && G.dbg_secs) {
            for (uint32_t i = 0; i < G.dbg_shnum; ++i)
                if (sec_name_eq(&G.dbg_secs[i], ".gnu_debugaltlink")) {
                    as = &G.dbg_secs[i];
                    src_map = G.dbg_map;
                    src_size = G.dbg_size;
                    break;
                }
        }
    }
    if (!as || as->off > src_size || as->size > src_size - as->off || as->size < 3)
        return;
    const uint8_t *p = src_map + as->off;
    size_t sz = (size_t)as->size;
    const uint8_t *nul = memchr(p, 0, sz);
    if (!nul)
        return;
    size_t nlen = (size_t)(nul - p);
    if (nlen == 0 || nlen >= sizeof G.dbg_alt_name)
        return;
    memcpy(G.dbg_alt_name, p, nlen);
    G.dbg_alt_name[nlen] = 0;
    if (G.path_len == 0 || G.path[0] != '/')
        return;
    char dir[4096];
    size_t dir_len = 0;
    for (size_t i = 0; i < G.path_len && G.path[i]; ++i)
        if (G.path[i] == '/') dir_len = i;
    if (dir_len == 0) dir_len = 1;
    if (dir_len >= sizeof dir) return;
    memcpy(dir, G.path, dir_len);
    dir[dir_len] = 0;
    char candidate[4096];
    for (int attempt = 0; attempt < 3; ++attempt) {
        if (attempt == 0) {
            if (!debug_candidate_path(candidate, sizeof candidate, dir, dir_len,
                                      "", G.dbg_alt_name)) continue;
        } else if (attempt == 1) {
            if (!debug_candidate_path(candidate, sizeof candidate, dir, dir_len,
                                      ".debug/", G.dbg_alt_name)) continue;
        } else {
            int k = snprintf(candidate, sizeof candidate, "/usr/lib/debug/%s",
                             G.dbg_alt_name);
            if (k <= 0 || (size_t)k >= sizeof candidate) continue;
        }
        int fd = open(candidate, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 64) {
            close(fd); continue;
        }
        size_t fsz = (size_t)st.st_size;
        if (fsz > (512ull << 20)) { close(fd); continue; }
        const uint8_t *map = mmap(NULL, fsz, PROT_READ, MAP_PRIVATE, fd, 0);
        close(fd);
        if (map == MAP_FAILED) continue;
        if (map[0] != 0x7f || map[1] != 'E' || map[2] != 'L' || map[3] != 'F'
            || map[4] != 2 || map[5] != 1 || rex_rd16(map + 18) != 62) {
            munmap((void *)map, fsz); continue;
        }
        RexSec *secs = NULL;
        uint32_t shnum = 0;
        if (!parse_sections_blob(map, fsz, rex_rd64(map + 40), rex_rd16(map + 58),
                                 rex_rd16(map + 60), rex_rd16(map + 62),
                                 &secs, &shnum)) {
            munmap((void *)map, fsz); continue;
        }
        if (rex_rd16(map + 16) == 1)
            etrel_assign_section_addrs(secs, shnum);
        G.dbg_alt_map = (uint8_t *)map;
        G.dbg_alt_size = fsz;
        G.dbg_alt_secs = secs;
        G.dbg_alt_shnum = shnum;
        G.dbg_alt_valid = 1;
        snprintf(dbg_source_path, sizeof dbg_source_path, "%s", candidate);
        snprintf(dbg_source_kind, sizeof dbg_source_kind, "debugaltlink");
        return;
    }
}

static void ensure_dwo_file(void)
{
    if (G.dwo_checked)
        return;
    G.dwo_checked = 1;
    if (!G.dwo_name[0] || G.path_len == 0 || G.path[0] != '/')
        return;
    char dir[4096];
    size_t dir_len = 0;
    for (size_t i = 0; i < G.path_len && G.path[i]; ++i)
        if (G.path[i] == '/') dir_len = i;
    if (dir_len == 0) dir_len = 1;
    if (dir_len >= sizeof dir) return;
    memcpy(dir, G.path, dir_len);
    dir[dir_len] = 0;
    char candidate[4096];
    int attempts = 0;
    if (G.dwo_name[0] == '/')
        snprintf(candidate, sizeof candidate, "%s", G.dwo_name), attempts = 1;
    else {
        debug_candidate_path(candidate, sizeof candidate, dir, dir_len, "",
                             G.dwo_name);
        attempts = 1;
        if (G.ndunits && G.dunits[0].comp_dir && G.dunits[0].comp_dir_len) {
            char comp[2048];
            size_t cl = G.dunits[0].comp_dir_len;
            if (cl < sizeof comp) {
                memcpy(comp, G.dunits[0].comp_dir, cl);
                comp[cl] = 0;
                char cand2[4096];
                if (debug_candidate_path(cand2, sizeof cand2, comp, strlen(comp),
                                         "", G.dwo_name)) {
                    int fd2 = open(cand2, O_RDONLY | O_CLOEXEC);
                    if (fd2 >= 0) {
                        close(fd2);
                        snprintf(candidate, sizeof candidate, "%s", cand2);
                    }
                }
            }
        }
    }
    for (int attempt = 0; attempt < attempts; ++attempt) {
        int fd = open(candidate, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 64) {
            close(fd); continue;
        }
        size_t fsz = (size_t)st.st_size;
        if (fsz > (256ull << 20)) { close(fd); continue; }
        const uint8_t *map = mmap(NULL, fsz, PROT_READ, MAP_PRIVATE, fd, 0);
        close(fd);
        if (map == MAP_FAILED) continue;
        if (map[0] != 0x7f || map[1] != 'E' || map[2] != 'L' || map[3] != 'F'
            || map[4] != 2 || map[5] != 1 || rex_rd16(map + 18) != 62) {
            munmap((void *)map, fsz); continue;
        }
        RexSec *secs = NULL;
        uint32_t shnum = 0;
        if (!parse_sections_blob(map, fsz, rex_rd64(map + 40), rex_rd16(map + 58),
                                 rex_rd16(map + 60), rex_rd16(map + 62),
                                 &secs, &shnum)) {
            munmap((void *)map, fsz); continue;
        }
        if (rex_rd16(map + 16) == 1)
            etrel_assign_section_addrs(secs, shnum);
        G.dwo_map = (uint8_t *)map;
        G.dwo_size = fsz;
        G.dwo_secs = secs;
        G.dwo_shnum = shnum;
        G.dwo_valid = 1;
        snprintf(dbg_source_path, sizeof dbg_source_path, "%s", candidate);
        snprintf(dbg_source_kind, sizeof dbg_source_kind, "dwo");
        return;
    }
}

static int dbg_section_variant(const char *name, const char *suffix,
                               DbgBlob *out)
{
    load_sections();
    if (suffix && suffix[0]) {
        ensure_dwo_file();
        if (G.dwo_valid
            && dbg_image_section(G.dwo_map, G.dwo_size, G.dwo_secs,
                                 G.dwo_shnum, "w:", name, suffix, out))
            return 1;
        return 0;
    }
    if (dbg_image_section(G.map, (size_t)G.size, G.secs, G.shnum,
                          "m:", name, "", out))
        return 1;
    ensure_debug_file();
    if (G.dbg_valid
        && dbg_image_section(G.dbg_map, G.dbg_size, G.dbg_secs,
                             G.dbg_shnum, "d:", name, "", out))
        return 1;
    ensure_alt_debug_file();
    if (G.dbg_alt_valid
        && dbg_image_section(G.dbg_alt_map, G.dbg_alt_size, G.dbg_alt_secs,
                             G.dbg_alt_shnum, "a:", name, "", out))
        return 1;
    return 0;
}

static int dbg_section(const char *name, DbgBlob *out)
{
    return dbg_section_variant(name, "", out);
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
    int cls = G.elf_class == 1 ? 1 : 2;
    uint64_t phnum = G.e_phnum;
    size_t phent = cls == 2 ? 56 : 32;
    if (phnum == 0xffff) {
        load_sections();
        if (G.sec_valid && G.shnum > 0)
            phnum = cls == 2 ? rex_rd32(G.map + G.e_shoff + 44)
                             : rex_rd32(G.map + G.e_shoff + 28);
        else
            return;
    }
    uint64_t hdr_min = cls == 2 ? 64 : 52;
    if (G.e_phentsize != phent || G.e_phoff < hdr_min || G.e_phoff > G.size
        || phnum > 0x100000u || phnum * phent > G.size - G.e_phoff)
        return;
    RexPhdr *ph = calloc((size_t)phnum, sizeof *ph);
    if (!ph)
        return;
    for (uint64_t i = 0; i < phnum; ++i) {
        const uint8_t *p = G.map + G.e_phoff + i * phent;
        if (cls == 2) {
            ph[i].type = rex_rd32(p);
            ph[i].flags = rex_rd32(p + 4);
            ph[i].off = rex_rd64(p + 8);
            ph[i].vaddr = rex_rd64(p + 16);
            ph[i].paddr = rex_rd64(p + 24);
            ph[i].filesz = rex_rd64(p + 32);
            ph[i].memsz = rex_rd64(p + 40);
            ph[i].align = rex_rd64(p + 48);
        } else {
            ph[i].type = rex_rd32(p);
            ph[i].off = rex_rd32(p + 4);
            ph[i].vaddr = rex_rd32(p + 8);
            ph[i].paddr = rex_rd32(p + 12);
            ph[i].filesz = rex_rd32(p + 16);
            ph[i].memsz = rex_rd32(p + 20);
            ph[i].flags = rex_rd32(p + 24);
            ph[i].align = rex_rd32(p + 28);
        }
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
    int found = 0;
    uint64_t off = 0, span = 0;
    for (size_t i = 0; i < G.shnum; ++i) {
        const RexSec *s = &G.secs[i];
        if (!(s->flags & 2) || s->type == 8 || s->type == 0)
            continue;
        if (s->off > G.size || s->size > G.size - s->off)
            continue;
        if (va < s->addr || va - s->addr >= s->size)
            continue;
        uint64_t rel = va - s->addr;
        uint64_t mapped = s->off + rel, available = s->size - rel;
        if (found && mapped != off)
            return 0;
        off = mapped;
        if (!found || available < span)
            span = available;
        found = 1;
    }
    if (found) {
        if (off_out) *off_out = off;
        if (avail_out) *avail_out = span;
    }
    return found;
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
    if (G.e_type == 1) {
        uint64_t resolved = 0;
        if (etrel_resolve_field_value(va, &resolved))
            *out = resolved;
    }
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
