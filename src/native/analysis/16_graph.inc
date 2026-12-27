/* Persistent whole-program reference graph and cache                      */

#define GRAPH_MAX_NODES 262144u
#define GRAPH_MAX_EDGES 1048576u
#define GRAPH_MAX_NAME_BYTES (8u * 1024 * 1024)
#define GRAPH_MAX_SYMS 131072u
#define GRAPH_CFG_CFG_BUDGET (64ull * 1024 * 1024)
#define GRAPH_CACHE_MAX (256ull * 1024 * 1024)

enum {
    GR_NONE = 0,
    GR_CALL,
    GR_TAIL_CALL,
    GR_JUMP,
    GR_COND_JUMP,
    GR_SWITCH_TABLE,
    GR_CODE_REF,
    GR_DATA_REF,
    GR_DATA_POINTER,
    GR_RELOC,
    GR_VTABLE_METHOD,
    GR_INDIRECT_CALL,
    GR_EH_CALL_SITE,
    GR_EH_LANDING_PAD,
    GR_EH_CLEANUP,
    GR_VIRTUAL_CALL,
    GR_VTABLE_REF,
};

typedef struct {
    uint64_t va;
    uint32_t name_off;
    uint32_t name_len;
    uint32_t in_count;
    uint32_t out_count;
    uint8_t kind;
    uint8_t pad[3];
} RefGraphNode;

typedef struct {
    uint64_t target;
    uint64_t source;
    uint64_t func;
    uint32_t info; /* role | validated<<8 | case_index<<12 */
    uint32_t reserved;
} RefGraphEdge;

typedef struct {
    uint64_t owner;
    uint32_t edge_idx;
    uint32_t pad;
} RefGraphOutEnt;

typedef struct {
    char magic[8];
    uint32_t version;
    uint32_t header_size;
    uint64_t path_hash;
    uint64_t dev;
    uint64_t ino;
    uint64_t src_size;
    int64_t mtime_sec;
    int64_t mtime_nsec;
    int64_t ctime_sec;
    int64_t ctime_nsec;
    uint64_t nnodes;
    uint64_t nedges;
    uint64_t name_bytes;
    uint64_t nodes_off;
    uint64_t edges_off;
    uint64_t outidx_off;
    uint64_t names_off;
    uint64_t file_size;
    uint64_t flags;
} RefGraphCacheHdr;

typedef struct {
    int fd;
    int mapped;
    const uint8_t *map;
    size_t size;
    const RefGraphCacheHdr *hdr;
    const RefGraphNode *nodes;
    const RefGraphEdge *edges;
    const RefGraphOutEnt *out;
    const uint8_t *names;
} RefGraphView;

typedef struct {
    uint64_t va;
    const uint8_t *name;
    uint32_t name_len;
    uint8_t type;
    uint8_t binding;
} RefGraphSym;

typedef struct {
    RefGraphNode *nodes;
    size_t nnodes, capnodes;
    RefGraphEdge *edges;
    size_t nedges, capedges;
    Buf names;
    uint64_t *map_keys;
    uint32_t *map_vals;
    size_t map_cap;
    RefGraphSym *syms;
    size_t nsyms;
    int truncated;
    uint64_t cfg_decoded;
} RefGraphBuilder;

static const char *graph_role_str(uint32_t role)
{
    switch (role) {
    case GR_CALL: return "call";
    case GR_TAIL_CALL: return "tail_call";
    case GR_JUMP: return "jump";
    case GR_COND_JUMP: return "conditional_jump";
    case GR_SWITCH_TABLE: return "switch_table";
    case GR_CODE_REF: return "code_reference";
    case GR_DATA_REF: return "data_reference";
    case GR_DATA_POINTER: return "data_pointer";
    case GR_RELOC: return "relocation";
    case GR_VTABLE_METHOD: return "vtable_method";
    case GR_INDIRECT_CALL: return "resolved_indirect_call";
    case GR_EH_CALL_SITE: return "eh_call_site";
    case GR_EH_LANDING_PAD: return "eh_landing_pad";
    case GR_EH_CLEANUP: return "eh_cleanup";
    case GR_VIRTUAL_CALL: return "virtual_call";
    case GR_VTABLE_REF: return "vtable_reference";
    default: return "reference";
    }
}

static uint64_t graph_path_hash(const uint8_t *path, size_t len)
{
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < len; ++i) {
        h ^= path[i];
        h *= 1099511628211ull;
    }
    return h;
}

static int graph_cache_dir(char *out, size_t cap)
{
    const char *env = getenv("REX_CACHE_DIR");
    if (env && *env) {
        snprintf(out, cap, "%s", env);
        return 1;
    }
    const char *xdg = getenv("XDG_CACHE_HOME");
    if (xdg && *xdg) {
        snprintf(out, cap, "%s/rex", xdg);
        return 1;
    }
    const char *home = getenv("HOME");
    if (home && *home) {
        snprintf(out, cap, "%s/.cache/rex", home);
        return 1;
    }
    snprintf(out, cap, "/tmp/rex-cache-%u", (unsigned)getuid());
    return 1;
}

static void graph_cache_path(char *out, size_t cap)
{
    char dir[3072];
    graph_cache_dir(dir, sizeof dir);
    uint64_t h = graph_path_hash((const uint8_t *)G.path, G.path_len);
    snprintf(out, cap, "%s/index-%016llx.bin", dir,
             (unsigned long long)h);
}

static int graph_mkdir_p(const char *path)
{
    char tmp[3072];
    size_t n = strlen(path);
    if (n == 0 || n >= sizeof tmp)
        return 0;
    memcpy(tmp, path, n + 1);
    for (size_t i = 1; i < n; ++i) {
        if (tmp[i] != '/')
            continue;
        tmp[i] = 0;
        if (mkdir(tmp, 0700) != 0 && errno != EEXIST)
            return 0;
        tmp[i] = '/';
    }
    if (mkdir(tmp, 0700) != 0 && errno != EEXIST)
        return 0;
    return 1;
}

static uint64_t graph_align8(uint64_t v);
static int graph_write_all(int fd, const void *data, size_t n);

#define FUNC_CACHE_VERSION 1

typedef struct {
    char magic[8];
    uint32_t version;
    uint32_t hdr_size;
    uint64_t path_hash;
    uint64_t dev;
    uint64_t ino;
    uint64_t src_size;
    int64_t mtime_sec;
    int64_t mtime_nsec;
    int64_t ctime_sec;
    int64_t ctime_nsec;
    uint64_t nfuncs;
    uint64_t name_bytes;
    uint64_t base_func_count;
    uint64_t flags;
    uint64_t exec_sections;
    uint64_t exec_bytes;
    uint64_t scanned_bytes;
    uint64_t decoded_bytes;
    uint64_t instructions;
    uint64_t direct_calls;
    uint64_t indirect_calls;
    uint64_t call_targets;
    uint64_t immediate_targets;
    uint32_t scan_limited;
    uint32_t discovery_limited;
    uint32_t decoder_error;
    uint32_t reserved;
} FuncCacheHdr;

typedef struct {
    uint64_t addr;
    uint64_t end;
    uint32_t name_off;
    uint32_t name_len;
    uint16_t source;
    uint8_t binding;
    uint8_t sym_type;
    uint32_t pad;
} FuncCacheRec;

static void func_cache_path(char *out, size_t cap)
{
    char dir[3072];
    graph_cache_dir(dir, sizeof dir);
    uint64_t h = graph_path_hash((const uint8_t *)G.path, G.path_len);
    snprintf(out, cap, "%s/funcs-%016llx.bin", dir,
             (unsigned long long)h);
}

static int func_cache_try_load(AnalyzeStats *stats_out)
{
    if (G.funcs_expanded && !stats_out)
        return 1;
    char path[4096];
    func_cache_path(path, sizeof path);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < (off_t)sizeof(FuncCacheHdr)
        || (uint64_t)st.st_size > (64ull << 20)) {
        close(fd);
        return 0;
    }
    size_t sz = (size_t)st.st_size;
    void *m = mmap(NULL, sz, PROT_READ, MAP_PRIVATE, fd, 0);
    if (m == MAP_FAILED) { close(fd); return 0; }
    const FuncCacheHdr *h = (const FuncCacheHdr *)m;
    uint64_t rec_off = graph_align8(sizeof *h);
    uint64_t names_off = graph_align8(rec_off + h->nfuncs * sizeof(FuncCacheRec));
    int ok = memcmp(h->magic, "REXFN1", 6) == 0
        && h->version == FUNC_CACHE_VERSION
        && h->hdr_size == sizeof *h
        && h->path_hash == graph_path_hash((const uint8_t *)G.path, G.path_len)
        && h->dev == G.identity_dev && h->ino == G.identity_ino
        && h->src_size == G.size
        && h->mtime_sec == G.identity_mtime_sec
        && h->mtime_nsec == G.identity_mtime_nsec
        && h->ctime_sec == G.identity_ctime_sec
        && h->ctime_nsec == G.identity_ctime_nsec
        && h->nfuncs > 0 && h->nfuncs <= 1000000
        && h->name_bytes <= (16ull << 20)
        && rec_off + h->nfuncs * sizeof(FuncCacheRec) <= sz
        && names_off + h->name_bytes <= sz;
    if (!ok) {
        munmap(m, sz);
        close(fd);
        return 0;
    }
    if (G.fn_cache_map) {
        munmap(G.fn_cache_map, G.fn_cache_size);
        if (G.fn_cache_fd >= 0) close(G.fn_cache_fd);
    }
    free(G.funcs);
    G.funcs = calloc((size_t)h->nfuncs, sizeof *G.funcs);
    if (!G.funcs) {
        munmap(m, sz);
        close(fd);
        return 0;
    }
    const FuncCacheRec *recs = (const FuncCacheRec *)((const uint8_t *)m + rec_off);
    const uint8_t *names = (const uint8_t *)m + names_off;
    for (uint64_t i = 0; i < h->nfuncs; ++i) {
        const FuncCacheRec *r = &recs[i];
        if (r->name_off > h->name_bytes || r->name_len > h->name_bytes - r->name_off
            || r->name_len > 4096) {
            free(G.funcs);
            G.funcs = NULL;
            munmap(m, sz);
            close(fd);
            return 0;
        }
        RexFunc *f = &G.funcs[i];
        f->addr = r->addr;
        f->end = r->end;
        f->name = r->name_len ? names + r->name_off : NULL;
        f->name_len = r->name_len;
        f->source = r->source;
        f->binding = r->binding;
        f->sym_type = r->sym_type;
    }
    G.nfuncs = (size_t)h->nfuncs;
    G.capfuncs = (size_t)h->nfuncs;
    G.funcs_loaded = 1;
    G.funcs_expanded = 1;
    G.base_func_count = (size_t)h->base_func_count;
    G.base_func_count_set = 1;
    G.fn_cache_map = m;
    G.fn_cache_size = sz;
    G.fn_cache_fd = fd;
    if (stats_out) {
        memset(stats_out, 0, sizeof *stats_out);
        stats_out->exec_sections = h->exec_sections;
        stats_out->exec_bytes = h->exec_bytes;
        stats_out->scanned_bytes = h->scanned_bytes;
        stats_out->decoded_bytes = h->decoded_bytes;
        stats_out->instructions = h->instructions;
        stats_out->direct_calls = h->direct_calls;
        stats_out->indirect_calls = h->indirect_calls;
        stats_out->call_targets = h->call_targets;
        stats_out->immediate_targets = h->immediate_targets;
        stats_out->scan_limited = (int)h->scan_limited;
        stats_out->discovery_limited = (int)h->discovery_limited;
        stats_out->decoder_error = (int)h->decoder_error;
    }
    return 1;
}

static void func_cache_save(const AnalyzeStats *st)
{
    if (!st || !G.funcs || !G.nfuncs)
        return;
    char dir[3072], path[4096];
    graph_cache_dir(dir, sizeof dir);
    if (!graph_mkdir_p(dir))
        return;
    func_cache_path(path, sizeof path);
    uint64_t name_bytes = 0;
    for (size_t i = 0; i < G.nfuncs; ++i)
        name_bytes += G.funcs[i].name_len;
    if (name_bytes > (16ull << 20))
        return;
    FuncCacheHdr h;
    memset(&h, 0, sizeof h);
    memcpy(h.magic, "REXFN1", 6);
    h.version = FUNC_CACHE_VERSION;
    h.hdr_size = sizeof h;
    h.path_hash = graph_path_hash((const uint8_t *)G.path, G.path_len);
    h.dev = G.identity_dev;
    h.ino = G.identity_ino;
    h.src_size = G.size;
    h.mtime_sec = G.identity_mtime_sec;
    h.mtime_nsec = G.identity_mtime_nsec;
    h.ctime_sec = G.identity_ctime_sec;
    h.ctime_nsec = G.identity_ctime_nsec;
    h.nfuncs = G.nfuncs;
    h.name_bytes = name_bytes;
    h.base_func_count = G.base_func_count_set ? G.base_func_count : G.nfuncs;
    h.exec_sections = st->exec_sections;
    h.exec_bytes = st->exec_bytes;
    h.scanned_bytes = st->scanned_bytes;
    h.decoded_bytes = st->decoded_bytes;
    h.instructions = st->instructions;
    h.direct_calls = st->direct_calls;
    h.indirect_calls = st->indirect_calls;
    h.call_targets = st->call_targets;
    h.immediate_targets = st->immediate_targets;
    h.scan_limited = (uint32_t)st->scan_limited;
    h.discovery_limited = (uint32_t)st->discovery_limited;
    h.decoder_error = (uint32_t)st->decoder_error;
    size_t rec_bytes = G.nfuncs * sizeof(FuncCacheRec);
    uint64_t rec_off = graph_align8(sizeof h);
    uint64_t names_off = graph_align8(rec_off + rec_bytes);
    size_t total = (size_t)(names_off + name_bytes);
    uint8_t *buf = calloc(1, total);
    if (!buf)
        return;
    FuncCacheRec *recs = (FuncCacheRec *)(buf + rec_off);
    uint8_t *names = buf + names_off;
    uint64_t noff = 0;
    for (size_t i = 0; i < G.nfuncs; ++i) {
        const RexFunc *f = &G.funcs[i];
        FuncCacheRec *r = &recs[i];
        r->addr = f->addr;
        r->end = f->end;
        r->name_off = (uint32_t)noff;
        r->name_len = (uint32_t)f->name_len;
        r->source = f->source;
        r->binding = f->binding;
        r->sym_type = f->sym_type;
        if (f->name_len && f->name) {
            memcpy(names + noff, f->name, f->name_len);
            noff += f->name_len;
        }
    }
    memcpy(buf, &h, sizeof h);
    char tmp[4096];
    snprintf(tmp, sizeof tmp, "%s.tmp.%d", path, (int)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) { free(buf); return; }
    int ok = graph_write_all(fd, buf, total);
    if (close(fd) != 0) ok = 0;
    free(buf);
    if (!ok || rename(tmp, path) != 0)
        unlink(tmp);
}

static void graph_builder_init(RefGraphBuilder *b)
{
    memset(b, 0, sizeof *b);
}

static void graph_builder_free(RefGraphBuilder *b)
{
    free(b->nodes);
    free(b->edges);
    free(b->names.data);
    free(b->map_keys);
    free(b->map_vals);
    free(b->syms);
    memset(b, 0, sizeof *b);
}

static int graph_map_rehash(RefGraphBuilder *b, size_t nc)
{
    uint64_t *nk = calloc(nc, sizeof *nk);
    uint32_t *nv = calloc(nc, sizeof *nv);
    if (!nk || !nv) { free(nk); free(nv); return 0; }
    if (b->map_keys) {
        for (size_t i = 0; i < b->map_cap; ++i) {
            if (!b->map_keys[i]) continue;
            uint64_t va = b->map_keys[i];
            size_t pos = va_hash_slot(va, nc);
            while (nk[pos]) pos = (pos + 1) & (nc - 1);
            nk[pos] = va;
            nv[pos] = b->map_vals[i];
        }
    }
    free(b->map_keys);
    free(b->map_vals);
    b->map_keys = nk;
    b->map_vals = nv;
    b->map_cap = nc;
    return 1;
}

static int graph_map_find(const RefGraphBuilder *b, uint64_t va)
{
    if (!b->map_keys || !va) return -1;
    size_t pos = va_hash_slot(va, b->map_cap);
    while (b->map_keys[pos]) {
        if (b->map_keys[pos] == va)
            return (int)b->map_vals[pos];
        pos = (pos + 1) & (b->map_cap - 1);
    }
    return -1;
}

static int graph_sym_cmp(const void *a, const void *b)
{
    const RefGraphSym *sa = a, *sb = b;
    if (sa->va < sb->va) return -1;
    if (sa->va > sb->va) return 1;
    if (sa->binding != sb->binding) return sa->binding > sb->binding ? -1 : 1;
    return 0;
}

static void graph_collect_syms(RefGraphBuilder *b)
{
    load_sections();
    if (!G.sec_valid || !G.secs)
        return;
    size_t cap = 0;
    for (size_t si = 0; si < G.shnum; ++si) {
        const RexSec *ss = &G.secs[si];
        if (ss->type != 2 && ss->type != 11) continue;
        if (ss->entsize != 24 || ss->off > G.size || ss->size > G.size - ss->off)
            continue;
        const RexSec *strsec = section_by_index(ss->link);
        if (!strsec || strsec->type != 3 || strsec->off > G.size
            || strsec->size > G.size - strsec->off)
            continue;
        uint64_t n = ss->size / 24;
        if (n > GRAPH_MAX_SYMS - b->nsyms) n = GRAPH_MAX_SYMS - b->nsyms;
        if (b->nsyms + n > cap) {
            size_t nc = cap ? cap * 2 : 512;
            while (nc < b->nsyms + n) nc *= 2;
            if (nc > GRAPH_MAX_SYMS) nc = GRAPH_MAX_SYMS;
            RefGraphSym *ns = realloc(b->syms, nc * sizeof *ns);
            if (!ns) break;
            b->syms = ns;
            cap = nc;
        }
        const uint8_t *tab = G.map + ss->off;
        const uint8_t *str = G.map + strsec->off;
        for (uint64_t i = 0; i < n; ++i) {
            const uint8_t *p = tab + i * 24;
            uint8_t info = p[4];
            uint8_t ty = info & 15;
            if (ty == 3 || ty == 4 || rex_rd16(p + 6) == 0)
                continue;
            uint64_t va = rex_rd64(p + 8);
            if (!va)
                continue;
            const uint8_t *nm = NULL;
            size_t nl = 0;
            str_at(str, (size_t)strsec->size, rex_rd32(p), &nm, &nl);
            if (!nl)
                continue;
            b->syms[b->nsyms++] = (RefGraphSym){ va, nm, (uint32_t)nl, ty,
                                              (uint8_t)(info >> 4) };
        }
        if (b->nsyms >= GRAPH_MAX_SYMS)
            break;
    }
    if (b->nsyms > 1)
        qsort(b->syms, b->nsyms, sizeof *b->syms, graph_sym_cmp);
}

static const RefGraphSym *graph_sym_find(const RefGraphBuilder *b, uint64_t va)
{
    size_t lo = 0, hi = b->nsyms;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (b->syms[mid].va < va) lo = mid + 1; else hi = mid;
    }
    if (lo < b->nsyms && b->syms[lo].va == va)
        return &b->syms[lo];
    return NULL;
}

static int graph_va_mapped(uint64_t va)
{
    if (!va)
        return 0;
    if (is_exec_va(va))
        return 1;
    return section_for_va(va) != NULL;
}

static void graph_classify_va(const RefGraphBuilder *b, uint64_t va,
                              uint8_t *kind, const uint8_t **name, size_t *name_len)
{
    *kind = TGT_UNKNOWN;
    *name = NULL;
    *name_len = 0;
    if (!va)
        return;
    if (is_exec_va(va)) {
        RexFunc ff;
        if (fast_resolve_func(va, &ff, 0) && ff.addr == va) {
            *kind = TGT_FUNCTION;
            *name = ff.name;
            *name_len = ff.name_len;
        } else {
            *kind = TGT_CODE;
        }
        return;
    }
    const RefGraphSym *sym = graph_sym_find(b, va);
    if (sym) {
        if (sym->name_len >= 4 && memcmp(sym->name, "_ZTV", 4) == 0) {
            *kind = TGT_VTABLE; *name = sym->name; *name_len = sym->name_len; return;
        }
        if (sym->name_len >= 4 && memcmp(sym->name, "_ZTI", 4) == 0) {
            *kind = TGT_TYPEINFO; *name = sym->name; *name_len = sym->name_len; return;
        }
        if (sym->name_len >= 4 && memcmp(sym->name, "_ZTS", 4) == 0) {
            *kind = TGT_TYPE_NAME; *name = sym->name; *name_len = sym->name_len; return;
        }
    }
    const uint8_t *str = NULL;
    size_t sl = 0;
    if (xref_read_printable_string(va, &str, &sl)) {
        *kind = TGT_STRING; *name = str; *name_len = sl; return;
    }
    if (sym) {
        if (sym->type == 2 || sym->type == 10) *kind = TGT_FUNCTION;
        else *kind = TGT_GLOBAL;
        *name = sym->name;
        *name_len = sym->name_len;
        return;
    }
    const RexSec *sc = section_for_va(va);
    if (sc) {
        if (sc->type == 8) *kind = TGT_BSS;
        else if (sc->flags & 1) *kind = TGT_DATA;
        else *kind = TGT_RODATA;
    }
}

static int graph_node_add_known(RefGraphBuilder *b, uint64_t va, uint8_t kind,
                                const uint8_t *name, size_t name_len)
{
    int existing = graph_map_find(b, va);
    if (existing >= 0) {
        RefGraphNode *n = &b->nodes[existing];
        if (n->name_len == 0 && name && name_len) {
            if (b->names.len + name_len <= GRAPH_MAX_NAME_BYTES) {
                n->name_off = (uint32_t)b->names.len;
                n->name_len = (uint32_t)name_len;
                buf_put(&b->names, name, name_len);
            }
        }
        if (n->kind == TGT_UNKNOWN || n->kind == TGT_CODE || n->kind == TGT_RODATA
            || n->kind == TGT_DATA) {
            if (kind != TGT_UNKNOWN)
                n->kind = kind;
        }
        return existing;
    }
    if (b->nnodes >= GRAPH_MAX_NODES) {
        b->truncated = 1;
        return -1;
    }
    if (b->nnodes == b->capnodes) {
        size_t nc = b->capnodes ? b->capnodes * 2 : 256;
        if (nc > GRAPH_MAX_NODES) nc = GRAPH_MAX_NODES;
        RefGraphNode *nn = realloc(b->nodes, nc * sizeof *nn);
        if (!nn) { b->truncated = 1; return -1; }
        b->nodes = nn;
        b->capnodes = nc;
    }
    if (!b->map_keys) {
        if (!graph_map_rehash(b, 512)) return -1;
    } else if ((b->nnodes + 1) * 2 >= b->map_cap) {
        if (!graph_map_rehash(b, b->map_cap * 2)) return -1;
    }
    uint32_t idx = (uint32_t)b->nnodes++;
    RefGraphNode *n = &b->nodes[idx];
    memset(n, 0, sizeof *n);
    n->va = va;
    n->kind = kind;
    if (name && name_len && b->names.len + name_len <= GRAPH_MAX_NAME_BYTES) {
        if (name_len > 256) name_len = 256;
        n->name_off = (uint32_t)b->names.len;
        n->name_len = (uint32_t)name_len;
        buf_put(&b->names, name, name_len);
    }
    size_t pos = va_hash_slot(va, b->map_cap);
    while (b->map_keys[pos]) pos = (pos + 1) & (b->map_cap - 1);
    b->map_keys[pos] = va;
    b->map_vals[pos] = idx;
    return (int)idx;
}

static int graph_node_add_va(RefGraphBuilder *b, uint64_t va)
{
    int existing = graph_map_find(b, va);
    if (existing >= 0)
        return existing;
    uint8_t kind = TGT_UNKNOWN;
    const uint8_t *name = NULL;
    size_t nl = 0;
    graph_classify_va(b, va, &kind, &name, &nl);
    if (kind == TGT_UNKNOWN)
        return -1;
    return graph_node_add_known(b, va, kind, name, nl);
}

static void graph_edge_add_conf(RefGraphBuilder *b, uint64_t source,
                                uint64_t target, uint64_t func, uint32_t role,
                                int validated, uint32_t case_index,
                                uint8_t confidence)
{
    if (!source || !target)
        return;
    if (graph_node_add_va(b, target) < 0)
        return;
    uint64_t owner = func ? func : source;
    if (func) {
        if (graph_node_add_va(b, func) < 0)
            return;
    }
    if (b->nedges >= GRAPH_MAX_EDGES) {
        b->truncated = 1;
        return;
    }
    if (b->nedges == b->capedges) {
        size_t nc = b->capedges ? b->capedges * 2 : 512;
        if (nc > GRAPH_MAX_EDGES) nc = GRAPH_MAX_EDGES;
        RefGraphEdge *ne = realloc(b->edges, nc * sizeof *ne);
        if (!ne) { b->truncated = 1; return; }
        b->edges = ne;
        b->capedges = nc;
    }
    RefGraphEdge *e = &b->edges[b->nedges++];
    memset(e, 0, sizeof *e);
    e->target = target;
    e->source = source;
    e->func = func;
    uint32_t info = role & 0xffu;
    if (validated) info |= 1u << 8;
    info |= (case_index & 0xffffu) << 12;
    info |= ((uint32_t)(confidence & 3u)) << 28;
    e->info = info;
    (void)owner;
}

static void graph_edge_add(RefGraphBuilder *b, uint64_t source, uint64_t target,
                           uint64_t func, uint32_t role, int validated,
                           uint32_t case_index)
{
    graph_edge_add_conf(b, source, target, func, role, validated, case_index,
                        ICONF_UNKNOWN);
}

static int graph_role_for_target(uint8_t kind)
{
    return (kind == TGT_FUNCTION || kind == TGT_CODE) ? GR_CODE_REF : GR_DATA_REF;
}

static void graph_scan_relocs(RefGraphBuilder *b)
{
    load_sections();
    if (!G.sec_valid || !G.secs)
        return;
    for (size_t si = 0; si < G.shnum; ++si) {
        const RexSec *rs = &G.secs[si];
        if (rs->type != 4 && rs->type != 9)
            continue;
        int rela = rs->type == 4;
        uint64_t esz = rela ? 24 : 16;
        if (rs->off > G.size || rs->size > G.size - rs->off)
            continue;
        if ((rs->entsize && rs->entsize != esz) || rs->size % esz)
            continue;
        const RexSec *symsec = NULL;
        const uint8_t *strtab = NULL;
        uint64_t strsz = 0, nsyms = 0;
        symtab_for_reloc(rs, &symsec, &strtab, &strsz, &nsyms);
        uint64_t n = rs->size / esz;
        for (uint64_t j = 0; j < n; ++j) {
            const uint8_t *p = G.map + rs->off + j * esz;
            uint64_t roff = rex_rd64(p);
            uint64_t info = rex_rd64(p + 8);
            uint32_t rtype = (uint32_t)(info & 0xffffffffu);
            uint32_t symidx = (uint32_t)(info >> 32);
            int64_t addend = rela ? (int64_t)rex_rd64(p + 16) : 0;
            uint64_t target = 0;
            if (!rela) {
                uint64_t voff = 0, avail = 0;
                if (va_to_file(roff, &voff, &avail) && avail >= 8)
                    addend = (int64_t)rex_rd64(G.map + voff);
            }
            if (rtype == 8 || rtype == 37) {
                target = (uint64_t)addend;
            } else if (symsec && symidx && symidx < nsyms) {
                RexSym sym;
                if (symbol_at(G.map + symsec->off, nsyms, symidx, &sym)
                    && sym.value) {
                    target = sym.value + (uint64_t)addend;
                }
            }
            if (target && graph_va_mapped(target)) {
                graph_edge_add(b, roff, target, 0, GR_RELOC, 1, 0);
                if (b->truncated) return;
            }
        }
    }
}

static void graph_scan_data_pointers(RefGraphBuilder *b)
{
    load_sections();
    if (!G.sec_valid || !G.secs)
        return;
    uint64_t budget = 64ull * 1024 * 1024;
    for (size_t si = 0; si < G.shnum && budget >= 8; ++si) {
        const RexSec *sc = &G.secs[si];
        if (!(sc->flags & 2) || (sc->flags & 4) || sc->type == 8)
            continue;
        if (sc->size < 8 || sc->off > G.size || sc->size > G.size - sc->off)
            continue;
        uint64_t len = sc->size;
        if (len > budget) {
            len = budget & ~7ull;
            b->truncated = 1;
        }
        uint64_t off = sc->off, va = sc->addr;
        while (len >= 8 && (va & 7)) { va++; off++; len--; }
        for (uint64_t p = 0; p + 8 <= len; p += 8) {
            uint64_t val = rex_rd64(G.map + off + p);
            if (!graph_va_mapped(val))
                continue;
            graph_edge_add(b, va + p, val, 0, GR_DATA_POINTER, 1, 0);
            if (b->truncated) return;
        }
        budget -= len;
    }
}

static void graph_scan_vtables(RefGraphBuilder *b)
{
    RttiRel *rels = NULL;
    size_t nrels = 0;
    if (!rtti_parse_relocs(&rels, &nrels))
        return;
    RttiSym *syms = NULL;
    size_t nsyms = 0;
    if (!rtti_collect_symbols(&syms, &nsyms)) {
        free(rels);
        return;
    }
    for (size_t i = 0; i < nsyms; ++i) {
        if (syms[i].name_len >= 4 && memcmp(syms[i].name, "_ZTV", 4) == 0) {
            uint64_t va = syms[i].addr;
            graph_node_add_known(b, va, TGT_VTABLE, syms[i].name, syms[i].name_len);
            uint64_t ti = rtti_resolve_ptr(rels, nrels, va + 8);
            if (ti && graph_va_mapped(ti))
                graph_edge_add(b, va, ti, 0, GR_DATA_REF, 1, 0);
            for (size_t mi = 0; mi < 256; ++mi) {
                uint64_t slot = va + 16 + mi * 8;
                uint64_t target = rtti_resolve_ptr(rels, nrels, slot);
                if (!target || !is_exec_va(target))
                    break;
                if (graph_node_add_va(b, target) >= 0)
                    graph_edge_add(b, va, target, 0, GR_VTABLE_METHOD, 1, (uint32_t)mi);
            }
            if (b->truncated) break;
        } else if (syms[i].name_len >= 4 && memcmp(syms[i].name, "_ZTI", 4) == 0) {
            graph_node_add_known(b, syms[i].addr, TGT_TYPEINFO,
                                 syms[i].name, syms[i].name_len);
        } else if (syms[i].name_len >= 4 && memcmp(syms[i].name, "_ZTS", 4) == 0) {
            graph_node_add_known(b, syms[i].addr, TGT_TYPE_NAME,
                                 syms[i].name, syms[i].name_len);
        }
    }
    /* Stripped vtable relocation heuristic. */
    for (size_t ri = 0; ri < nrels; ++ri) {
        uint64_t loc = rels[ri].loc;
        uint64_t ti = rels[ri].target;
        if (loc < 8 || (loc & 7) || is_exec_va(ti))
            continue;
        uint64_t nameptr = rtti_resolve_ptr(rels, nrels, ti + 8);
        const uint8_t *sname = NULL;
        size_t snlen = 0;
        if (!nameptr || !rtti_read_string_va(nameptr, &sname, &snlen))
            continue;
        Buf mangled = {0}, cls = {0};
        buf_lit(&mangled, "_Z");
        buf_put(&mangled, sname, snlen);
        int ok = demangle_symbol(mangled.data, mangled.len, &cls);
        free(mangled.data);
        if (!ok || !cls.len) { free(cls.data); continue; }
        uint64_t va = loc - 8;
        graph_node_add_known(b, va, TGT_VTABLE, cls.data, cls.len);
        if (graph_node_add_va(b, ti) >= 0)
            graph_edge_add(b, va, ti, 0, GR_DATA_REF, 1, 0);
        for (size_t mi = 0; mi < 256; ++mi) {
            uint64_t slot = va + 16 + mi * 8;
            uint64_t target = rtti_resolve_ptr(rels, nrels, slot);
            if (!target || !is_exec_va(target))
                break;
            if (graph_node_add_va(b, target) >= 0)
                graph_edge_add(b, va, target, 0, GR_VTABLE_METHOD, 1, (uint32_t)mi);
        }
        free(cls.data);
        if (b->truncated) break;
    }
    free(rels);
    free(syms);
}

static void graph_scan_instruction(RefGraphBuilder *b, uint64_t func, uint64_t fend,
                                   const cs_insn *ci, uint64_t insn_va)
{
    if (!ci->detail)
        return;
    int is_call = ci->id == X86_INS_CALL || insn_has_group(ci, CS_GRP_CALL);
    int is_jump = insn_has_group(ci, CS_GRP_JUMP);
    int is_uncond = ci->id == X86_INS_JMP;
    const cs_x86 *x = &ci->detail->x86;
    int handled_control = 0;
    if ((is_call || is_jump) && x->op_count >= 1
        && x->operands[0].type == X86_OP_IMM) {
        uint64_t target = (uint64_t)x->operands[0].imm;
        if (target && graph_va_mapped(target)) {
            uint32_t role = is_call ? GR_CALL
                : (is_uncond ? ((target < func || (fend && target >= fend))
                                ? GR_TAIL_CALL : GR_JUMP)
                             : GR_COND_JUMP);
            if ((is_call || is_uncond) && graph_node_add_va(b, target) >= 0) {
                /* Tail-call classification needs the caller end; func range
                   is approximated by first instruction block's function start. */
                graph_edge_add_conf(b, insn_va, target, func, role, 1, 0,
                                    ICONF_EXACT);
            } else if (!is_call && !is_uncond
                       && graph_node_add_va(b, target) >= 0) {
                graph_edge_add(b, insn_va, target, func, role, 1, 0);
            }
        }
        handled_control = 1;
    }
    if (handled_control && is_call)
        return;
    for (uint8_t oi = 0; oi < x->op_count; ++oi) {
        const cs_x86_op *op = &x->operands[oi];
        if (op->type == X86_OP_IMM) {
            if (handled_control && oi == 0)
                continue;
            uint64_t target = (uint64_t)op->imm;
            if (!target || !graph_va_mapped(target))
                continue;
            int nidx = graph_node_add_va(b, target);
            if (nidx < 0)
                continue;
            const RefGraphNode *tn = &b->nodes[nidx];
            graph_edge_add(b, insn_va, target, func,
                           (uint32_t)graph_role_for_target(tn->kind), 1, 0);
        } else if (op->type == X86_OP_MEM) {
            uint64_t target = 0;
            if (op->mem.base == X86_REG_RIP) {
                target = (uint64_t)(ci->address + ci->size
                                    + (uint64_t)op->mem.disp);
            } else if (op->mem.base == X86_REG_INVALID
                       && op->mem.index == X86_REG_INVALID) {
                target = (uint64_t)op->mem.disp;
            }
            if (!target || !graph_va_mapped(target))
                continue;
            int nidx = graph_node_add_va(b, target);
            if (nidx < 0)
                continue;
            const RefGraphNode *tn = &b->nodes[nidx];
            graph_edge_add(b, insn_va, target, func,
                           (uint32_t)graph_role_for_target(tn->kind), 1, 0);
        }
        if (b->truncated)
            return;
    }
}

static void graph_build(RefGraphBuilder *b)
{
    graph_builder_init(b);
    graph_collect_syms(b);
    ensure_functions_expanded();
    for (size_t i = 0; i < G.nfuncs; ++i) {
        const RexFunc *f = &G.funcs[i];
        if (!f->addr)
            continue;
        graph_node_add_known(b, f->addr, TGT_FUNCTION, f->name, f->name_len);
        if (b->truncated)
            return;
    }
    for (size_t i = 0; i < G.nfuncs; ++i) {
        const RexFunc *f = &G.funcs[i];
        if (!f->addr)
            continue;
        uint64_t fsz = f->end > f->addr ? f->end - f->addr : 4096;
        if (b->cfg_decoded + fsz > GRAPH_CFG_CFG_BUDGET) {
            b->truncated = 1;
            break;
        }
        CFG cfg;
        if (!cfg_parse(f->addr, f->end, &cfg)) {
            cfg_free(&cfg);
            continue;
        }
        b->cfg_decoded += cfg.bytes_decoded;
        for (size_t j = 0; j < cfg.njtables && !b->truncated; ++j) {
            const RJumpTable *jt = &cfg.jtables[j];
            for (uint32_t k = 0; k < jt->case_count; ++k) {
                uint64_t target = jt->case_targets[k];
                if (!target)
                    continue;
                graph_edge_add(b, jt->site, target, f->addr,
                               GR_SWITCH_TABLE, 1, k);
                if (b->truncated) break;
            }
        }
        for (size_t ii = 0; ii < cfg.ninsns && !b->truncated; ++ii) {
            const RInsn *ri = &cfg.insns[ii];
            const uint8_t *cp = ri->bytes;
            size_t clen = ri->size;
            uint64_t a = ri->va;
            if (!cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn))
                continue;
            graph_scan_instruction(b, f->addr, f->end, G.cfg_insn, ri->va);
        }
        for (size_t ei = 0; ei < cfg.neh_edges && !b->truncated; ++ei) {
            const REhEdge *ee = &cfg.eh_edges[ei];
            if (!ee->landing_pad)
                continue;
            if (graph_node_add_va(b, ee->call_site) >= 0
                && graph_node_add_va(b, ee->landing_pad) >= 0) {
                graph_edge_add(b, ee->call_site, ee->landing_pad, f->addr,
                               GR_EH_CALL_SITE, 1, 0);
                uint32_t role = ee->cleanup ? GR_EH_CLEANUP : GR_EH_LANDING_PAD;
                graph_edge_add(b, f->addr, ee->landing_pad, f->addr,
                               role, 1, 0);
                if (ee->cleanup)
                    graph_edge_add(b, f->addr, ee->landing_pad, f->addr,
                                   GR_EH_LANDING_PAD, 1, 0);
            }
        }
        if (!b->truncated) {
            VCallResult vc;
            if (analysis_resolve_indirect_calls(&cfg, f->addr, &vc) == AN_OK) {
                for (size_t vi = 0; vi < vc.nitems && !b->truncated; ++vi) {
                    const VCallEdge *ve = &vc.items[vi];
                    if (!ve->target || !ve->site
                        || !graph_va_mapped(ve->target))
                        continue;
                    graph_node_add_va(b, ve->site);
                    if (graph_node_add_va(b, ve->target) < 0)
                        continue;
                    uint32_t role = ve->confidence == ICONF_VTABLE
                        ? GR_VIRTUAL_CALL : GR_INDIRECT_CALL;
                    graph_edge_add_conf(b, ve->site, ve->target, f->addr,
                                        role, 1, ve->slot, ve->confidence);
                    if (ve->vtable && graph_va_mapped(ve->vtable)
                        && graph_node_add_va(b, ve->vtable) >= 0)
                        graph_edge_add_conf(b, ve->site, ve->vtable, f->addr,
                                            GR_VTABLE_REF, 1, ve->slot,
                                            ve->confidence);
                }
                analysis_vcall_result_free(&vc);
            }
        }
        cfg_free(&cfg);
    }
    if (!b->truncated) {
        graph_scan_relocs(b);
        graph_scan_data_pointers(b);
        graph_scan_vtables(b);
    }
}

static int graph_node_cmp(const void *a, const void *b)
{
    const RefGraphNode *na = a, *nb = b;
    if (na->va < nb->va) return -1;
    if (na->va > nb->va) return 1;
    return 0;
}

static int graph_edge_cmp(const void *a, const void *b)
{
    const RefGraphEdge *ea = a, *eb = b;
    if (ea->target < eb->target) return -1;
    if (ea->target > eb->target) return 1;
    if (ea->source < eb->source) return -1;
    if (ea->source > eb->source) return 1;
    if (ea->func < eb->func) return -1;
    if (ea->func > eb->func) return 1;
    if (ea->info < eb->info) return -1;
    if (ea->info > eb->info) return 1;
    return 0;
}

static int graph_node_find_sorted(const RefGraphNode *nodes, size_t n, uint64_t va)
{
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (nodes[mid].va < va) lo = mid + 1; else hi = mid;
    }
    if (lo < n && nodes[lo].va == va)
        return (int)lo;
    return -1;
}

static const RefGraphEdge *graph_sort_edges_ref;

static int graph_out_cmp(const void *a, const void *b)
{
    const RefGraphOutEnt *oa = a, *ob = b;
    if (oa->owner < ob->owner) return -1;
    if (oa->owner > ob->owner) return 1;
    const RefGraphEdge *ea = &graph_sort_edges_ref[oa->edge_idx];
    const RefGraphEdge *eb = &graph_sort_edges_ref[ob->edge_idx];
    if (ea->target < eb->target) return -1;
    if (ea->target > eb->target) return 1;
    if (oa->edge_idx < ob->edge_idx) return -1;
    if (oa->edge_idx > ob->edge_idx) return 1;
    return 0;
}

static int graph_write_all(int fd, const void *data, size_t n)
{
    const uint8_t *p = data;
    size_t done = 0;
    while (done < n) {
        ssize_t w = write(fd, p + done, n - done);
        if (w <= 0) return 0;
        done += (size_t)w;
    }
    return 1;
}

static uint64_t graph_align8(uint64_t v) { return (v + 7ull) & ~7ull; }

static int graph_builder_write(RefGraphBuilder *b, const char *cache_path)
{
    if (b->nnodes == 0)
        return 0;
    qsort(b->nodes, b->nnodes, sizeof *b->nodes, graph_node_cmp);
    if (b->nedges > 1)
        qsort(b->edges, b->nedges, sizeof *b->edges, graph_edge_cmp);
    /* Dedup identical edges. */
    size_t out = 0;
    for (size_t i = 0; i < b->nedges; ++i) {
        if (out > 0 && memcmp(&b->edges[out - 1], &b->edges[i],
                              sizeof *b->edges) == 0)
            continue;
        b->edges[out++] = b->edges[i];
    }
    b->nedges = out;
    for (size_t i = 0; i < b->nnodes; ++i) {
        b->nodes[i].in_count = 0;
        b->nodes[i].out_count = 0;
    }
    RefGraphOutEnt *outidx = b->nedges ? malloc(b->nedges * sizeof *outidx) : NULL;
    if (b->nedges && !outidx)
        return 0;
    for (size_t i = 0; i < b->nedges; ++i) {
        RefGraphEdge *e = &b->edges[i];
        uint64_t owner = e->func ? e->func : e->source;
        int ti = graph_node_find_sorted(b->nodes, b->nnodes, e->target);
        if (ti >= 0) b->nodes[ti].in_count++;
        int oi = graph_node_find_sorted(b->nodes, b->nnodes, owner);
        if (oi >= 0) b->nodes[oi].out_count++;
        outidx[i] = (RefGraphOutEnt){ owner, (uint32_t)i, 0 };
    }
    graph_sort_edges_ref = b->edges;
    if (b->nedges > 1)
        qsort(outidx, b->nedges, sizeof *outidx, graph_out_cmp);
    RefGraphCacheHdr hdr;
    memset(&hdr, 0, sizeof hdr);
    memcpy(hdr.magic, "REXIDX1", 8);
    hdr.version = 3;
    hdr.header_size = (uint32_t)sizeof hdr;
    hdr.path_hash = graph_path_hash((const uint8_t *)G.path, G.path_len);
    hdr.dev = G.identity_dev;
    hdr.ino = G.identity_ino;
    hdr.src_size = G.size;
    hdr.mtime_sec = G.identity_mtime_sec;
    hdr.mtime_nsec = G.identity_mtime_nsec;
    hdr.ctime_sec = G.identity_ctime_sec;
    hdr.ctime_nsec = G.identity_ctime_nsec;
    hdr.nnodes = b->nnodes;
    hdr.nedges = b->nedges;
    hdr.name_bytes = b->names.len;
    hdr.nodes_off = graph_align8(sizeof hdr);
    hdr.edges_off = graph_align8(hdr.nodes_off + hdr.nnodes * sizeof(RefGraphNode));
    hdr.outidx_off = graph_align8(hdr.edges_off + hdr.nedges * sizeof(RefGraphEdge));
    hdr.names_off = graph_align8(hdr.outidx_off + hdr.nedges * sizeof(RefGraphOutEnt));
    hdr.file_size = hdr.names_off + hdr.name_bytes;
    hdr.flags = b->truncated ? 1 : 0;
    char tmp[4096];
    snprintf(tmp, sizeof tmp, "%s.tmp.%d", cache_path, (int)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) { free(outidx); return 0; }
    int ok = graph_write_all(fd, &hdr, sizeof hdr);
    if (ok && hdr.nodes_off > sizeof hdr) {
        static uint8_t zeros[8];
        uint64_t pad = hdr.nodes_off - sizeof hdr;
        while (pad >= sizeof zeros) { ok = graph_write_all(fd, zeros, sizeof zeros); pad -= sizeof zeros; if (!ok) break; }
    }
    if (ok) ok = graph_write_all(fd, b->nodes, b->nnodes * sizeof(RefGraphNode));
    if (ok && hdr.edges_off > hdr.nodes_off + hdr.nnodes * sizeof(RefGraphNode)) {
        uint64_t pad = hdr.edges_off - (hdr.nodes_off + hdr.nnodes * sizeof(RefGraphNode));
        if (pad > 8) pad = 8;
        static uint8_t zeros2[8];
        ok = graph_write_all(fd, zeros2, (size_t)pad);
    }
    if (ok && b->nedges)
        ok = graph_write_all(fd, b->edges, b->nedges * sizeof(RefGraphEdge));
    if (ok && hdr.outidx_off > hdr.edges_off + hdr.nedges * sizeof(RefGraphEdge)) {
        uint64_t pad = hdr.outidx_off - (hdr.edges_off + b->nedges * sizeof(RefGraphEdge));
        if (pad > 8) pad = 8;
        static uint8_t zeros3[8];
        ok = graph_write_all(fd, zeros3, (size_t)pad);
    }
    if (ok && b->nedges)
        ok = graph_write_all(fd, outidx, b->nedges * sizeof(RefGraphOutEnt));
    if (ok && hdr.names_off > hdr.outidx_off + hdr.nedges * sizeof(RefGraphOutEnt)) {
        uint64_t pad = hdr.names_off - (hdr.outidx_off + b->nedges * sizeof(RefGraphOutEnt));
        if (pad > 8) pad = 8;
        static uint8_t zeros4[8];
        ok = graph_write_all(fd, zeros4, (size_t)pad);
    }
    if (ok && b->names.len)
        ok = graph_write_all(fd, b->names.data, b->names.len);
    if (close(fd) != 0)
        ok = 0;
    if (!ok) {
        unlink(tmp);
        free(outidx);
        return 0;
    }
    if (rename(tmp, cache_path) != 0) {
        unlink(tmp);
        free(outidx);
        return 0;
    }
    free(outidx);
    return 1;
}

static int graph_view_open(RefGraphView *v)
{
    memset(v, 0, sizeof *v);
    v->fd = -1;
    char path[4096];
    graph_cache_path(path, sizeof path);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0
        || (uint64_t)st.st_size > GRAPH_CACHE_MAX) {
        close(fd);
        return 0;
    }
    void *m = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (m == MAP_FAILED) { close(fd); return 0; }
    const RefGraphCacheHdr *h = (const RefGraphCacheHdr *)m;
    if (st.st_size < (off_t)sizeof *h || memcmp(h->magic, "REXIDX1", 7) != 0
        || h->version != 3 || h->header_size != sizeof *h
        || h->path_hash != graph_path_hash((const uint8_t *)G.path, G.path_len)
        || h->dev != G.identity_dev || h->ino != G.identity_ino
        || h->src_size != G.size || h->mtime_sec != G.identity_mtime_sec
        || h->mtime_nsec != G.identity_mtime_nsec
        || h->ctime_sec != G.identity_ctime_sec
        || h->ctime_nsec != G.identity_ctime_nsec
        || h->nnodes > GRAPH_MAX_NODES || h->nedges > GRAPH_MAX_EDGES
        || h->name_bytes > GRAPH_MAX_NAME_BYTES
        || h->nodes_off < sizeof *h || h->nodes_off > h->file_size
        || h->edges_off > h->file_size || h->outidx_off > h->file_size
        || h->names_off > h->file_size
        || h->nodes_off + h->nnodes * sizeof(RefGraphNode) > h->file_size
        || h->edges_off + h->nedges * sizeof(RefGraphEdge) > h->file_size
        || h->outidx_off + h->nedges * sizeof(RefGraphOutEnt) > h->file_size
        || h->names_off + h->name_bytes > h->file_size
        || (uint64_t)st.st_size < h->file_size) {
        munmap(m, (size_t)st.st_size);
        close(fd);
        return 0;
    }
    v->fd = fd;
    v->mapped = 1;
    v->map = (const uint8_t *)m;
    v->size = (size_t)st.st_size;
    v->hdr = h;
    v->nodes = (const RefGraphNode *)(v->map + h->nodes_off);
    v->edges = (const RefGraphEdge *)(v->map + h->edges_off);
    v->out = (const RefGraphOutEnt *)(v->map + h->outidx_off);
    v->names = v->map + h->names_off;
    return 1;
}

static void graph_view_close(RefGraphView *v)
{
    if (v->mapped && v->map)
        munmap((void *)v->map, v->size);
    if (v->fd >= 0)
        close(v->fd);
    memset(v, 0, sizeof *v);
    v->fd = -1;
}

static int graph_cache_ensure(RefGraphView *v, int *built)
{
    if (built) *built = 0;
    if (graph_view_open(v))
        return 1;
    char dir[3072], path[4096];
    graph_cache_dir(dir, sizeof dir);
    if (!graph_mkdir_p(dir))
        return 0;
    graph_cache_path(path, sizeof path);
    RefGraphBuilder b;
    graph_build(&b);
    int ok = graph_builder_write(&b, path);
    graph_builder_free(&b);
    if (!ok)
        return 0;
    if (built) *built = 1;
    return graph_view_open(v);
}

static const RefGraphNode *graph_view_node(const RefGraphView *v, uint64_t va)
{
    int idx = graph_node_find_sorted(v->nodes, (size_t)v->hdr->nnodes, va);
    return idx >= 0 ? &v->nodes[idx] : NULL;
}

static void graph_emit_node_name_view(Buf *out, const RefGraphView *v, const RefGraphNode *n)
{
    if (n->kind == TGT_FUNCTION && n->name_len == 0) {
        char tmp[32];
        int k = snprintf(tmp, sizeof tmp, "sub_%llx", (unsigned long long)n->va);
        buf_json_str(out, (const uint8_t *)tmp, (size_t)k);
    } else if (n->name_len && n->name_off + n->name_len <= v->hdr->name_bytes) {
        buf_json_str(out, v->names + n->name_off, n->name_len);
    } else {
        buf_json_str(out, (const uint8_t *)"", 0);
    }
}

static const char *graph_edge_role(const RefGraphEdge *e)
{
    return graph_role_str(e->info & 0xffu);
}

static int graph_edge_validated(const RefGraphEdge *e)
{
    return (e->info >> 8) & 1;
}

static uint32_t graph_edge_case_index(const RefGraphEdge *e)
{
    return (e->info >> 12) & 0xffffu;
}

static void graph_emit_edge(Buf *out, const RefGraphView *v, const RefGraphEdge *e)
{
    buf_ch(out, '{');
    int f = 1;
    buf_hex_field(out, "from", e->source, &f);
    buf_hex_field(out, "to", e->target, &f);
    buf_key(out, "role", &f);
    const char *role = graph_edge_role(e);
    buf_json_cstr(out, role, strlen(role));
    if (e->func)
        buf_hex_field(out, "function", e->func, &f);
    const RefGraphNode *sn = graph_view_node(v, e->source);
    const RefGraphNode *tn = graph_view_node(v, e->target);
    if (sn) {
        buf_key(out, "source_kind", &f);
        const char *s = target_kind_str(sn->kind);
        buf_json_cstr(out, s, strlen(s));
    }
    if (tn) {
        buf_key(out, "target_kind", &f);
        const char *s = target_kind_str(tn->kind);
        buf_json_cstr(out, s, strlen(s));
    }
    uint32_t role_id = e->info & 0xffu;
    if (role_id == GR_SWITCH_TABLE)
        buf_dec_field(out, "case_index", graph_edge_case_index(e), &f);
    if (role_id == GR_CALL || role_id == GR_TAIL_CALL
        || role_id == GR_INDIRECT_CALL || role_id == GR_VIRTUAL_CALL) {
        const char *cs = call_confidence_str((uint8_t)((e->info >> 28) & 3u));
        buf_key(out, "confidence", &f);
        buf_json_cstr(out, cs, strlen(cs));
    }
    if (role_id == GR_VIRTUAL_CALL)
        buf_dec_field(out, "vtable_slot", graph_edge_case_index(e), &f);
    if (!graph_edge_validated(e))
        buf_bool_field(out, "validated", 0, &f);
    buf_ch(out, '}');
}

static const char *graph_kind_filter_str(uint8_t kind)
{
    switch (kind) {
    case TGT_FUNCTION: return "function";
    case TGT_CODE: return "code";
    case TGT_STRING: return "string";
    case TGT_GLOBAL: return "global";
    case TGT_TYPEINFO: return "typeinfo";
    case TGT_TYPE_NAME: return "type_name";
    case TGT_VTABLE: return "vtable";
    case TGT_RODATA: return "rodata";
    case TGT_DATA: return "data";
    case TGT_BSS: return "bss";
    default: return "unknown";
    }
}

static int graph_kind_matches(uint8_t kind, const uint8_t *filter, size_t flen)
{
    if (!flen) return 1;
    if (flen == 4 && memcmp(filter, "type", 4) == 0)
        return kind == TGT_TYPEINFO || kind == TGT_TYPE_NAME || kind == TGT_VTABLE;
    const char *k = graph_kind_filter_str(kind);
    return strlen(k) == flen && memcmp(k, filter, flen) == 0;
}

static int emit_index_query(Buf *out, int force)
{
    RefGraphView v;
    int built = 0;
    if (force) {
        char dir[3072], path[4096];
        graph_cache_dir(dir, sizeof dir);
        graph_mkdir_p(dir);
        graph_cache_path(path, sizeof path);
        unlink(path);
    }
    if (!graph_cache_ensure(&v, &built))
        return AN_ERR_IO;
    uint64_t counts[16];
    memset(counts, 0, sizeof counts);
    for (uint64_t i = 0; i < v.hdr->nnodes; ++i) {
        uint8_t k = v.nodes[i].kind;
        if (k < 16) counts[k]++;
    }
    uint64_t edges = v.hdr->nedges;
    char cache_path[4096];
    graph_cache_path(cache_path, sizeof cache_path);
    buf_lit(out, "{\"schema_version\":1,\"cache_hit\":");
    buf_lit(out, built ? "false" : "true");
    buf_lit(out, ",\"cache_path\":");
    buf_json_cstr(out, cache_path, strlen(cache_path));
    buf_lit(out, ",\"nodes\":");
    buf_dec(out, v.hdr->nnodes);
    buf_lit(out, ",\"edges\":");
    buf_dec(out, edges);
    buf_lit(out, ",\"functions\":");
    buf_dec(out, counts[TGT_FUNCTION]);
    buf_lit(out, ",\"strings\":");
    buf_dec(out, counts[TGT_STRING]);
    buf_lit(out, ",\"globals\":");
    buf_dec(out, counts[TGT_GLOBAL]);
    buf_lit(out, ",\"types\":");
    buf_dec(out, counts[TGT_TYPEINFO] + counts[TGT_TYPE_NAME] + counts[TGT_VTABLE]);
    buf_lit(out, ",\"vtables\":");
    buf_dec(out, counts[TGT_VTABLE]);
    buf_lit(out, ",\"truncated\":");
    buf_lit(out, (v.hdr->flags & 1) ? "true" : "false");
    buf_ch(out, '}');
    graph_view_close(&v);
    return AN_OK;
}

static int emit_graph_query(Buf *out, uint64_t mode, uint64_t arg,
                            uint64_t limit, const uint8_t *filter, size_t filter_len)
{
    if (limit == 0 || limit > 256)
        limit = 64;
    RefGraphView v;
    int built = 0;
    if (!graph_cache_ensure(&v, &built))
        return AN_ERR_IO;
    if (mode == 0) {
        uint64_t va = arg;
        const RefGraphNode *n = graph_view_node(&v, va);
        uint8_t kind = n ? n->kind : TGT_UNKNOWN;
        const uint8_t *name = NULL;
        size_t name_len = 0;
        if (!n) {
            RefGraphBuilder empty;
            memset(&empty, 0, sizeof empty);
            graph_collect_syms(&empty);
            const RefGraphSym *sym = graph_sym_find(&empty, va);
            if (sym) {
                if (sym->name_len >= 4 && memcmp(sym->name, "_ZTV", 4) == 0) kind = TGT_VTABLE;
                else if (sym->name_len >= 4 && memcmp(sym->name, "_ZTI", 4) == 0) kind = TGT_TYPEINFO;
                else if (sym->name_len >= 4 && memcmp(sym->name, "_ZTS", 4) == 0) kind = TGT_TYPE_NAME;
                else if (sym->type == 2 || sym->type == 10) kind = TGT_FUNCTION;
                else kind = TGT_GLOBAL;
                name = sym->name;
                name_len = sym->name_len;
            } else if (xref_read_printable_string(va, &name, &name_len)) {
                kind = TGT_STRING;
            } else if (is_exec_va(va)) {
                RexFunc ff;
                if (fast_resolve_func(va, &ff, 0) && ff.addr == va) {
                    kind = TGT_FUNCTION; name = ff.name; name_len = ff.name_len;
                } else kind = TGT_CODE;
            } else {
                const RexSec *sc = section_for_va(va);
                if (sc) kind = sc->type == 8 ? TGT_BSS : (sc->flags & 1) ? TGT_DATA : TGT_RODATA;
            }
            free(empty.syms);
        }
        buf_lit(out, "{\"schema_version\":1,\"query\":\"node\",\"cache_hit\":");
        buf_lit(out, built ? "false" : "true");
        buf_lit(out, ",\"va\":");
        buf_hex_str(out, va);
        buf_lit(out, ",\"kind\":");
        const char *ks = target_kind_str(kind);
        buf_json_cstr(out, ks, strlen(ks));
        buf_lit(out, ",\"name\":");
        if (n)
            graph_emit_node_name_view(out, &v, n);
        else if (name && name_len)
            buf_json_str(out, name, name_len);
        else {
            char tmp[32];
            int k = snprintf(tmp, sizeof tmp, "sub_%llx", (unsigned long long)va);
            buf_json_cstr(out, tmp, (size_t)k);
        }
        if (n) {
            buf_lit(out, ",\"refs_in\":");
            buf_dec(out, n->in_count);
            buf_lit(out, ",\"refs_out\":");
            buf_dec(out, n->out_count);
        }
        buf_lit(out, ",\"incoming\":[");
        uint64_t rows = 0;
        const RefGraphEdge *in_begin = v.edges;
        size_t nn = (size_t)v.hdr->nedges;
        size_t lo = 0, hi = nn;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (in_begin[mid].target < va) lo = mid + 1; else hi = mid;
        }
        int in_trunc = 0;
        for (size_t i = lo; i < nn && in_begin[i].target == va; ++i) {
            if (rows >= limit) { in_trunc = 1; break; }
            if (rows) buf_ch(out, ',');
            graph_emit_edge(out, &v, &in_begin[i]);
            rows++;
        }
        buf_lit(out, "],\"outgoing\":[");
        rows = 0;
        size_t no = nn;
        lo = 0; hi = no;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (v.out[mid].owner < va) lo = mid + 1; else hi = mid;
        }
        int out_trunc = 0;
        for (size_t i = lo; i < no && v.out[i].owner == va; ++i) {
            if (rows >= limit) { out_trunc = 1; break; }
            if (rows) buf_ch(out, ',');
            graph_emit_edge(out, &v, &v.edges[v.out[i].edge_idx]);
            rows++;
        }
        buf_lit(out, "],\"incoming_truncated\":");
        buf_lit(out, in_trunc ? "true" : "false");
        buf_lit(out, ",\"outgoing_truncated\":");
        buf_lit(out, out_trunc ? "true" : "false");
        buf_lit(out, ",\"stop_reason\":");
        buf_ch(out, '"');
        buf_lit(out, (in_trunc || out_trunc) ? "page_limit" : "end");
        buf_ch(out, '"');
        buf_ch(out, '}');
        graph_view_close(&v);
        return AN_OK;
    }
    uint64_t cursor = arg;
    if (cursor > v.hdr->nnodes)
        return AN_ERR_CURSOR;
    buf_lit(out, "{\"schema_version\":1,\"query\":\"nodes\",\"cache_hit\":");
    buf_lit(out, built ? "false" : "true");
    buf_lit(out, ",\"items\":[");
    uint64_t rows = 0;
    uint64_t next = 0;
    int has_next = 0;
    for (uint64_t i = cursor; i < v.hdr->nnodes; ++i) {
        const RefGraphNode *n = &v.nodes[i];
        if (!graph_kind_matches(n->kind, filter, filter_len))
            continue;
        if (rows >= limit) {
            has_next = 1;
            next = i;
            break;
        }
        if (rows) buf_ch(out, ',');
        buf_ch(out, '{');
        int f = 1;
        buf_hex_field(out, "va", n->va, &f);
        buf_key(out, "kind", &f);
        const char *ks = target_kind_str(n->kind);
        buf_json_cstr(out, ks, strlen(ks));
        buf_key(out, "name", &f);
        graph_emit_node_name_view(out, &v, n);
        buf_dec_field(out, "refs_in", n->in_count, &f);
        buf_dec_field(out, "refs_out", n->out_count, &f);
        buf_ch(out, '}');
        rows++;
    }
    buf_lit(out, "],\"stop_reason\":");
    buf_ch(out, '"');
    buf_lit(out, has_next ? "page_limit" : "end");
    buf_ch(out, '"');
    if (has_next) {
        buf_lit(out, ",\"next_cursor\":\"");
        buf_hex(out, next);
        buf_ch(out, '"');
    }
    buf_ch(out, '}');
    graph_view_close(&v);
    return AN_OK;
}
