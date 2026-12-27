/* Persistent whole-program reference graph and cache                      */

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
    SimFpRec *fps;
    size_t nfps, capfps;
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
    case GR_DEPENDENCY_IMPORT: return "dependency_import";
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

#define FUNC_CACHE_VERSION 5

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
    uint64_t disc_reloc_targets;
    uint64_t disc_data_targets;
    uint64_t disc_vtable_targets;
    uint64_t disc_go_functions;
    uint64_t disc_gap_functions;
    uint64_t disc_tail_targets;
    uint64_t disc_data_bytes;
    uint64_t disc_evidence_candidates;
    uint32_t scan_limited;
    uint32_t discovery_limited;
    uint32_t decoder_error;
    uint32_t data_scan_limited;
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
    G.disc_reloc_targets = h->disc_reloc_targets;
    G.disc_data_targets = h->disc_data_targets;
    G.disc_vtable_targets = h->disc_vtable_targets;
    G.disc_go_functions = h->disc_go_functions;
    G.disc_gap_functions = h->disc_gap_functions;
    G.disc_tail_targets = h->disc_tail_targets;
    G.disc_data_bytes = h->disc_data_bytes;
    G.disc_evidence_candidates = h->disc_evidence_candidates;
    G.disc_data_limited = (int)h->data_scan_limited;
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
    h.disc_reloc_targets = G.disc_reloc_targets;
    h.disc_data_targets = G.disc_data_targets;
    h.disc_vtable_targets = G.disc_vtable_targets;
    h.disc_go_functions = G.disc_go_functions;
    h.disc_gap_functions = G.disc_gap_functions;
    h.disc_tail_targets = G.disc_tail_targets;
    h.disc_data_bytes = G.disc_data_bytes;
    h.disc_evidence_candidates = G.disc_evidence_candidates;
    h.scan_limited = (uint32_t)st->scan_limited;
    h.discovery_limited = (uint32_t)st->discovery_limited;
    h.decoder_error = (uint32_t)st->decoder_error;
    h.data_scan_limited = (uint32_t)G.disc_data_limited;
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
    free(b->fps);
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
    uint32_t syment = elf_sym_entsize();
    for (size_t si = 0; si < G.shnum; ++si) {
        const RexSec *ss = &G.secs[si];
        if (ss->type != 2 && ss->type != 11) continue;
        if (ss->entsize != syment || ss->off > G.size || ss->size > G.size - ss->off)
            continue;
        const RexSec *strsec = section_by_index(ss->link);
        if (!strsec || strsec->type != 3 || strsec->off > G.size
            || strsec->size > G.size - strsec->off)
            continue;
        uint64_t n = ss->size / syment;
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
            const uint8_t *p = tab + i * syment;
            uint8_t info = elf_sym_info(p);
            uint8_t ty = info & 15;
            if (ty == 3 || ty == 4 || elf_sym_shndx(p) == 0)
                continue;
            uint64_t va = elf_sym_value(p);
            if (!va)
                continue;
            const uint8_t *nm = NULL;
            size_t nl = 0;
            str_at(str, (size_t)strsec->size, elf_sym_name(p), &nm, &nl);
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
    const RexImportSlot *imp = import_find_slot(va);
    if (imp) {
        *kind = TGT_IMPORT;
        *name = imp->name;
        *name_len = imp->name_len;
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

static void graph_node_force_name(RefGraphBuilder *b, int idx,
                                 const uint8_t *name, size_t name_len)
{
    if (idx < 0 || idx >= (int)b->nnodes || !name || !name_len)
        return;
    if (name_len > 256) name_len = 256;
    if (b->names.len + name_len > GRAPH_MAX_NAME_BYTES)
        return;
    RefGraphNode *n = &b->nodes[idx];
    n->name_off = (uint32_t)b->names.len;
    n->name_len = (uint32_t)name_len;
    buf_put(&b->names, name, name_len);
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

static void graph_edge_add_meta(RefGraphBuilder *b, uint64_t source,
                                uint64_t target, uint64_t func, uint32_t role,
                                int validated, uint32_t case_index,
                                uint8_t confidence, uint64_t aux,
                                uint32_t meta)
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
    e->reserved = meta;
    e->aux = aux;
    (void)owner;
}

static void graph_edge_add_conf(RefGraphBuilder *b, uint64_t source,
                                uint64_t target, uint64_t func, uint32_t role,
                                int validated, uint32_t case_index,
                                uint8_t confidence)
{
    graph_edge_add_meta(b, source, target, func, role, validated, case_index,
                        confidence, 0, 0);
}

static void graph_edge_add(RefGraphBuilder *b, uint64_t source, uint64_t target,
                           uint64_t func, uint32_t role, int validated,
                           uint32_t case_index)
{
    graph_edge_add_meta(b, source, target, func, role, validated, case_index,
                        ICONF_UNKNOWN, 0, 0);
}

static void graph_builder_add_fp(RefGraphBuilder *b, uint64_t va, const SimFp *fp)
{
    if (!b || !fp || !va)
        return;
    if (b->nfps >= GRAPH_MAX_FPS) {
        b->truncated = 1;
        return;
    }
    if (b->nfps == b->capfps) {
        size_t nc = b->capfps ? b->capfps * 2 : 256;
        if (nc > GRAPH_MAX_FPS) nc = GRAPH_MAX_FPS;
        SimFpRec *nf = realloc(b->fps, nc * sizeof *nf);
        if (!nf) { b->truncated = 1; return; }
        b->fps = nf;
        b->capfps = nc;
    }
    SimFpRec *r = &b->fps[b->nfps++];
    memset(r, 0, sizeof *r);
    r->source_va = va;
    r->fp = *fp;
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

static void graph_scan_dependencies(RefGraphBuilder *b)
{
    load_dynamic();
    if (!G.dyn.loaded || !G.dyn.strtab)
        return;
    load_plts();
    load_gots();
    if (!G.ngots)
        return;
    DepSet ds;
    if (!depset_build(&ds)) {
        depset_free(&ds);
        return;
    }
    for (size_t gi = 0; gi < G.ngots && !b->truncated; ++gi) {
        const GotRel *gr = &G.gots[gi];
        if (!gr->got || !gr->name || !gr->name_len)
            continue;
        const LibInfo *hit_lib = NULL;
        const LibExport *hit_ex = NULL;
        for (size_t li = 0; li < ds.nlibs; ++li) {
            const LibInfo *needle = &ds.libs[li];
            int vm = 0;
            const LibExport *ex = lib_lookup_export(needle, gr->name,
                                                    gr->name_len, NULL, 0, &vm);
            if (!ex)
                continue;
            hit_lib = needle;
            hit_ex = ex;
            if (ex->version_len)
                break;
        }
        char display[512];
        int dl = 0;
        if (hit_ex && hit_lib) {
            const char *libname = hit_lib->soname_len
                ? (const char *)hit_lib->soname : hit_lib->path;
            const char *slash = strrchr(libname, '/');
            if (slash) libname = slash + 1;
            if (hit_ex->version_len) {
                dl = snprintf(display, sizeof display, "%.*s@%.*s [%s]",
                              (int)gr->name_len, (const char *)gr->name,
                              (int)hit_ex->version_len,
                              (const char *)hit_ex->version, libname);
            } else {
                dl = snprintf(display, sizeof display, "%.*s [%s]",
                              (int)gr->name_len, (const char *)gr->name,
                              libname);
            }
        } else {
            dl = snprintf(display, sizeof display, "%.*s [unresolved]",
                          (int)gr->name_len, (const char *)gr->name);
        }
        if (dl < 0) dl = 0;
        if ((size_t)dl >= sizeof display) dl = (int)sizeof display - 1;
        int dep_ni = graph_node_add_known(b, gr->got, TGT_IMPORT,
                                          (const uint8_t *)display,
                                          (size_t)dl);
        graph_node_force_name(b, dep_ni, (const uint8_t *)display,
                              (size_t)dl);
        for (size_t pi = 0; pi < G.nplts; ++pi) {
            if (G.plts[pi].got != gr->got)
                continue;
            uint64_t stub = G.plts[pi].stub;
            if (stub && graph_node_add_va(b, stub) >= 0)
                graph_edge_add_conf(b, stub, gr->got, stub,
                                    GR_DEPENDENCY_IMPORT, 1, 0,
                                    hit_ex ? ICONF_EXACT : ICONF_UNKNOWN);
            break;
        }
    }
    depset_free(&ds);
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
    int is_call = arch_insn_is_call(ci);
    int is_jump = arch_insn_is_jump(ci);
    int is_uncond = arch_insn_is_uncond_jmp(ci);
    int handled_control = 0;
    uint64_t ctgt = 0;
    if ((is_call || is_jump) && arch_insn_imm_target(ci, &ctgt) && ctgt) {
        uint64_t target = ctgt;
        uint64_t norm = target;
        if (G.arch == REX_ARCH_ARM && (norm & 1)) norm &= ~1ull;
        if (graph_va_mapped(norm) || graph_va_mapped(target)) {
            if (!graph_va_mapped(target)) target = norm;
            uint32_t role = is_call ? GR_CALL
                : (is_uncond ? ((target < func || (fend && target >= fend))
                                ? GR_TAIL_CALL : GR_JUMP)
                             : GR_COND_JUMP);
            if ((is_call || is_uncond) && graph_node_add_va(b, target) >= 0) {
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
    uint64_t refs[8];
    int nr = arch_insn_collect_refs(ci, refs, 8);
    for (int ri = 0; ri < nr; ++ri) {
        uint64_t target = refs[ri];
        if (handled_control && ri == 0 && target == ctgt)
            continue;
        if (G.arch == REX_ARCH_ARM && (target & 1) && !graph_va_mapped(target))
            target &= ~1ull;
        if (!target || !graph_va_mapped(target))
            continue;
        int nidx = graph_node_add_va(b, target);
        if (nidx < 0)
            continue;
        const RefGraphNode *tn = &b->nodes[nidx];
        int import_call = is_call && tn->kind == TGT_IMPORT;
        if (import_call)
            graph_edge_add_conf(b, insn_va, target, func, GR_CALL, 1, 0,
                                ICONF_EXACT);
        else
            graph_edge_add(b, insn_va, target, func,
                           (uint32_t)graph_role_for_target(tn->kind), 1, 0);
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
        {
            SimFp fp;
            sim_fp_from_cfg(&cfg, &fp, NULL);
            graph_builder_add_fp(b, f->addr, &fp);
        }
        for (size_t j = 0; j < cfg.njtables && !b->truncated; ++j) {
            const RJumpTable *jt = &cfg.jtables[j];
            for (uint32_t k = 0; k < jt->case_count; ++k) {
                uint64_t target = jt->case_targets[k];
                if (!target)
                    continue;
                graph_edge_add_meta(b, jt->site, target, f->addr,
                                    GR_SWITCH_TABLE, 1, k, ICONF_UNKNOWN,
                                    jt->table_base, jt->entry_size);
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
                    graph_edge_add_meta(b, ve->site, ve->target, f->addr,
                                        role, 1, ve->slot, ve->confidence,
                                        ve->vtable, ve->slot);
                    if (ve->vtable && graph_va_mapped(ve->vtable)
                        && graph_node_add_va(b, ve->vtable) >= 0)
                        graph_edge_add_meta(b, ve->site, ve->vtable, f->addr,
                                            GR_VTABLE_REF, 1, ve->slot,
                                            ve->confidence, ve->vtable,
                                            ve->slot);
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
        graph_scan_dependencies(b);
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

static int graph_fp_cmp(const void *a, const void *b)
{
    const SimFpRec *fa = a, *fb = b;
    return fa->source_va < fb->source_va ? -1 : fa->source_va > fb->source_va ? 1 : 0;
}

static uint64_t graph_page_count(uint64_t n, uint64_t page_size)
{
    return n ? (n + page_size - 1) / page_size : 0;
}

static int graph_write_pad(int fd, uint64_t *cur, uint64_t target)
{
    static const uint8_t zeros[4096];
    while (*cur < target) {
        uint64_t n = target - *cur;
        if (n > sizeof zeros) n = sizeof zeros;
        if (!graph_write_all(fd, zeros, (size_t)n))
            return 0;
        *cur += n;
    }
    return *cur == target;
}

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
    if (b->nfps > 1)
        qsort(b->fps, b->nfps, sizeof *b->fps, graph_fp_cmp);
    for (size_t i = 0; i < b->nnodes; ++i) {
        b->nodes[i].in_count = 0;
        b->nodes[i].out_count = 0;
    }
    for (size_t i = 0; i < b->nfps; ++i) {
        int ni = graph_node_find_sorted(b->nodes, (size_t)b->nnodes,
                                        b->fps[i].source_va);
        if (ni >= 0) {
            b->fps[i].name_off = b->nodes[ni].name_off;
            b->fps[i].name_len = b->nodes[ni].name_len;
        } else {
            b->fps[i].name_off = 0;
            b->fps[i].name_len = 0;
        }
    }
    RefGraphOutEnt *outidx = b->nedges ? malloc(b->nedges * sizeof *outidx) : NULL;
    if (b->nedges && !outidx)
        return 0;
    for (size_t i = 0; i < b->nedges; ++i) {
        RefGraphEdge *e = &b->edges[i];
        uint64_t owner = e->func ? e->func : e->source;
        int ti = graph_node_find_sorted(b->nodes, (size_t)b->nnodes, e->target);
        if (ti >= 0) b->nodes[ti].in_count++;
        int oi = graph_node_find_sorted(b->nodes, (size_t)b->nnodes, owner);
        if (oi >= 0) b->nodes[oi].out_count++;
        outidx[i] = (RefGraphOutEnt){ owner, (uint32_t)i, 0 };
    }
    graph_sort_edges_ref = b->edges;
    if (b->nedges > 1)
        qsort(outidx, b->nedges, sizeof *outidx, graph_out_cmp);
    RefGraphCacheHdr hdr;
    memset(&hdr, 0, sizeof hdr);
    memcpy(hdr.magic, "REXIDX1", 8);
    hdr.version = GRAPH_CACHE_VERSION;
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
    hdr.nfp = b->nfps;
    hdr.flags = b->truncated ? 1 : 0;
    hdr.page_size_nodes = GRAPH_NODE_PAGE;
    hdr.page_size_edges = GRAPH_EDGE_PAGE;
    hdr.page_size_out = GRAPH_OUT_PAGE;
    hdr.page_size_names = GRAPH_NAME_PAGE;
    hdr.page_size_fps = GRAPH_FP_PAGE;
    hdr.node_pages = graph_page_count(hdr.nnodes, GRAPH_NODE_PAGE);
    hdr.edge_pages = graph_page_count(hdr.nedges, GRAPH_EDGE_PAGE);
    hdr.out_pages = graph_page_count(hdr.nedges, GRAPH_OUT_PAGE);
    hdr.name_pages = graph_page_count(hdr.name_bytes, GRAPH_NAME_PAGE);
    hdr.fp_pages = graph_page_count(hdr.nfp, GRAPH_FP_PAGE);
    uint64_t total_pages = hdr.node_pages + hdr.edge_pages + hdr.out_pages
                         + hdr.name_pages + hdr.fp_pages;
    if (total_pages >= GRAPH_MAX_PAGES) {
        free(outidx);
        return 0;
    }
    RefGraphPage *pages = calloc((size_t)total_pages, sizeof *pages);
    if (!pages) {
        free(outidx);
        return 0;
    }
    hdr.page_table_off = graph_align8(sizeof hdr);
    uint64_t cur = graph_align8(hdr.page_table_off
                                + total_pages * sizeof(RefGraphPage));
    size_t pi = 0;
    for (uint64_t p = 0; p < hdr.node_pages; ++p, ++pi) {
        uint64_t at = p * GRAPH_NODE_PAGE;
        uint64_t cnt = hdr.nnodes - at;
        if (cnt > GRAPH_NODE_PAGE) cnt = GRAPH_NODE_PAGE;
        pages[pi].off = cur;
        pages[pi].count = (uint32_t)cnt;
        pages[pi].bytes = (uint32_t)(cnt * sizeof(RefGraphNode));
        cur = graph_align8(cur + pages[pi].bytes);
    }
    for (uint64_t p = 0; p < hdr.edge_pages; ++p, ++pi) {
        uint64_t at = p * GRAPH_EDGE_PAGE;
        uint64_t cnt = hdr.nedges - at;
        if (cnt > GRAPH_EDGE_PAGE) cnt = GRAPH_EDGE_PAGE;
        pages[pi].off = cur;
        pages[pi].count = (uint32_t)cnt;
        pages[pi].bytes = (uint32_t)(cnt * sizeof(RefGraphEdge));
        cur = graph_align8(cur + pages[pi].bytes);
    }
    for (uint64_t p = 0; p < hdr.out_pages; ++p, ++pi) {
        uint64_t at = p * GRAPH_OUT_PAGE;
        uint64_t cnt = hdr.nedges - at;
        if (cnt > GRAPH_OUT_PAGE) cnt = GRAPH_OUT_PAGE;
        pages[pi].off = cur;
        pages[pi].count = (uint32_t)cnt;
        pages[pi].bytes = (uint32_t)(cnt * sizeof(RefGraphOutEnt));
        cur = graph_align8(cur + pages[pi].bytes);
    }
    for (uint64_t p = 0; p < hdr.name_pages; ++p, ++pi) {
        uint64_t at = p * GRAPH_NAME_PAGE;
        uint64_t cnt = hdr.name_bytes - at;
        if (cnt > GRAPH_NAME_PAGE) cnt = GRAPH_NAME_PAGE;
        pages[pi].off = cur;
        pages[pi].count = (uint32_t)cnt;
        pages[pi].bytes = (uint32_t)cnt;
        cur = graph_align8(cur + pages[pi].bytes);
    }
    for (uint64_t p = 0; p < hdr.fp_pages; ++p, ++pi) {
        uint64_t at = p * GRAPH_FP_PAGE;
        uint64_t cnt = hdr.nfp - at;
        if (cnt > GRAPH_FP_PAGE) cnt = GRAPH_FP_PAGE;
        pages[pi].off = cur;
        pages[pi].count = (uint32_t)cnt;
        pages[pi].bytes = (uint32_t)(cnt * sizeof(SimFpRec));
        cur = graph_align8(cur + pages[pi].bytes);
    }
    hdr.file_size = cur;
    hdr.nodes_off = hdr.node_pages ? pages[0].off : 0;
    hdr.edges_off = hdr.edge_pages ? pages[hdr.node_pages].off : 0;
    hdr.outidx_off = hdr.out_pages ? pages[hdr.node_pages + hdr.edge_pages].off : 0;
    hdr.names_off = hdr.name_pages
        ? pages[hdr.node_pages + hdr.edge_pages + hdr.out_pages].off : 0;
    char tmp[4096];
    snprintf(tmp, sizeof tmp, "%s.tmp.%d", cache_path, (int)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) { free(outidx); free(pages); return 0; }
    int ok = graph_write_all(fd, &hdr, sizeof hdr);
    uint64_t wcur = sizeof hdr;
    if (ok) ok = graph_write_pad(fd, &wcur, hdr.page_table_off);
    if (ok) { ok = graph_write_all(fd, pages, total_pages * sizeof *pages); wcur += total_pages * sizeof *pages; }
    if (ok && hdr.node_pages) {
        for (uint64_t p = 0; p < hdr.node_pages && ok; ++p) {
            const RefGraphPage *pg = &pages[p];
            ok = graph_write_pad(fd, &wcur, pg->off)
                && graph_write_all(fd, &b->nodes[p * GRAPH_NODE_PAGE], pg->bytes);
            wcur += pg->bytes;
        }
    }
    if (ok && hdr.edge_pages) {
        for (uint64_t p = 0; p < hdr.edge_pages && ok; ++p) {
            const RefGraphPage *pg = &pages[hdr.node_pages + p];
            ok = graph_write_pad(fd, &wcur, pg->off)
                && graph_write_all(fd, &b->edges[p * GRAPH_EDGE_PAGE], pg->bytes);
            wcur += pg->bytes;
        }
    }
    if (ok && hdr.out_pages) {
        for (uint64_t p = 0; p < hdr.out_pages && ok; ++p) {
            const RefGraphPage *pg = &pages[hdr.node_pages + hdr.edge_pages + p];
            ok = graph_write_pad(fd, &wcur, pg->off)
                && graph_write_all(fd, &outidx[p * GRAPH_OUT_PAGE], pg->bytes);
            wcur += pg->bytes;
        }
    }
    if (ok && hdr.name_pages) {
        for (uint64_t p = 0; p < hdr.name_pages && ok; ++p) {
            const RefGraphPage *pg = &pages[hdr.node_pages + hdr.edge_pages
                                             + hdr.out_pages + p];
            ok = graph_write_pad(fd, &wcur, pg->off)
                && graph_write_all(fd, b->names.data + p * GRAPH_NAME_PAGE,
                                   pg->bytes);
            wcur += pg->bytes;
        }
    }
    if (ok && hdr.fp_pages) {
        for (uint64_t p = 0; p < hdr.fp_pages && ok; ++p) {
            const RefGraphPage *pg = &pages[hdr.node_pages + hdr.edge_pages
                                             + hdr.out_pages + hdr.name_pages + p];
            ok = graph_write_pad(fd, &wcur, pg->off)
                && graph_write_all(fd, &b->fps[p * GRAPH_FP_PAGE], pg->bytes);
            wcur += pg->bytes;
        }
    }
    if (ok)
        ok = graph_write_pad(fd, &wcur, hdr.file_size);
    if (close(fd) != 0)
        ok = 0;
    free(pages);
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

static int graph_view_open_internal(const char *path, RefGraphView *v,
                                    int require_identity)
{
    memset(v, 0, sizeof *v);
    v->fd = -1;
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
    uint64_t fsz = (uint64_t)st.st_size;
    int ok = 0;
    if (require_identity) {
        ok = fsz >= sizeof *h && memcmp(h->magic, "REXIDX1", 7) == 0
            && h->version == GRAPH_CACHE_VERSION && h->header_size == sizeof *h
            && h->path_hash == graph_path_hash((const uint8_t *)G.path, G.path_len)
            && h->dev == G.identity_dev && h->ino == G.identity_ino
            && h->src_size == G.size && h->mtime_sec == G.identity_mtime_sec
            && h->mtime_nsec == G.identity_mtime_nsec
            && h->ctime_sec == G.identity_ctime_sec
            && h->ctime_nsec == G.identity_ctime_nsec;
    } else if (fsz >= sizeof *h) {
        ok = memcmp(h->magic, "REXIDX1", 7) == 0
            && h->version == GRAPH_CACHE_VERSION && h->header_size == sizeof *h;
    }
    if (ok) {
        ok = h->nnodes <= GRAPH_MAX_NODES && h->nedges <= GRAPH_MAX_EDGES
            && h->name_bytes <= GRAPH_MAX_NAME_BYTES && h->nfp <= GRAPH_MAX_FPS
            && h->page_size_nodes == GRAPH_NODE_PAGE
            && h->page_size_edges == GRAPH_EDGE_PAGE
            && h->page_size_out == GRAPH_OUT_PAGE
            && h->page_size_names == GRAPH_NAME_PAGE
            && h->page_size_fps == GRAPH_FP_PAGE;
    }
    uint64_t np = ok ? h->node_pages : 0;
    uint64_t ep = ok ? h->edge_pages : 0;
    uint64_t op = ok ? h->out_pages : 0;
    uint64_t nap = ok ? h->name_pages : 0;
    uint64_t fpp = ok ? h->fp_pages : 0;
    if (ok) {
        uint64_t total = np + ep + op + nap + fpp;
        ok = np == graph_page_count(h->nnodes, GRAPH_NODE_PAGE)
            && ep == graph_page_count(h->nedges, GRAPH_EDGE_PAGE)
            && op == graph_page_count(h->nedges, GRAPH_OUT_PAGE)
            && nap == graph_page_count(h->name_bytes, GRAPH_NAME_PAGE)
            && fpp == graph_page_count(h->nfp, GRAPH_FP_PAGE)
            && total < GRAPH_MAX_PAGES
            && h->page_table_off >= sizeof *h
            && h->page_table_off <= fsz
            && total <= (fsz - h->page_table_off) / sizeof(RefGraphPage)
            && h->file_size <= fsz;
    }
    if (ok) {
        const RefGraphPage *pages =
            (const RefGraphPage *)((const uint8_t *)m + h->page_table_off);
        uint64_t rem_nodes = h->nnodes, rem_edges = h->nedges;
        uint64_t rem_names = h->name_bytes, rem_fps = h->nfp;
        uint64_t idx = 0;
        for (uint64_t p = 0; p < np && ok; ++p, ++idx) {
            const RefGraphPage *pg = &pages[idx];
            uint64_t cnt = rem_nodes > GRAPH_NODE_PAGE ? GRAPH_NODE_PAGE : rem_nodes;
            ok = pg->off >= sizeof *h && pg->off <= h->file_size
                && pg->count == cnt
                && (uint64_t)pg->bytes == cnt * sizeof(RefGraphNode)
                && pg->bytes <= h->file_size - pg->off;
            rem_nodes -= cnt;
        }
        for (uint64_t p = 0; p < ep && ok; ++p, ++idx) {
            const RefGraphPage *pg = &pages[idx];
            uint64_t cnt = rem_edges > GRAPH_EDGE_PAGE ? GRAPH_EDGE_PAGE : rem_edges;
            ok = pg->off >= sizeof *h && pg->off <= h->file_size
                && pg->count == cnt
                && (uint64_t)pg->bytes == cnt * sizeof(RefGraphEdge)
                && pg->bytes <= h->file_size - pg->off;
            rem_edges -= cnt;
        }
        uint64_t rem_out = h->nedges;
        for (uint64_t p = 0; p < op && ok; ++p, ++idx) {
            const RefGraphPage *pg = &pages[idx];
            uint64_t cnt = rem_out > GRAPH_OUT_PAGE ? GRAPH_OUT_PAGE : rem_out;
            ok = pg->off >= sizeof *h && pg->off <= h->file_size
                && pg->count == cnt
                && (uint64_t)pg->bytes == cnt * sizeof(RefGraphOutEnt)
                && pg->bytes <= h->file_size - pg->off;
            rem_out -= cnt;
        }
        for (uint64_t p = 0; p < nap && ok; ++p, ++idx) {
            const RefGraphPage *pg = &pages[idx];
            uint64_t cnt = rem_names > GRAPH_NAME_PAGE ? GRAPH_NAME_PAGE : rem_names;
            ok = pg->off >= sizeof *h && pg->off <= h->file_size
                && pg->count == cnt && pg->bytes == cnt
                && pg->bytes <= h->file_size - pg->off;
            rem_names -= cnt;
        }
        for (uint64_t p = 0; p < fpp && ok; ++p, ++idx) {
            const RefGraphPage *pg = &pages[idx];
            uint64_t cnt = rem_fps > GRAPH_FP_PAGE ? GRAPH_FP_PAGE : rem_fps;
            ok = pg->off >= sizeof *h && pg->off <= h->file_size
                && pg->count == cnt
                && (uint64_t)pg->bytes == cnt * sizeof(SimFpRec)
                && pg->bytes <= h->file_size - pg->off;
            rem_fps -= cnt;
        }
        ok = ok && rem_nodes == 0 && rem_edges == 0 && rem_out == 0
            && rem_names == 0 && rem_fps == 0;
        if (ok) {
            v->fd = fd;
            v->mapped = 1;
            v->map = (const uint8_t *)m;
            v->size = (size_t)st.st_size;
            v->hdr = h;
            v->pages = pages;
            v->node_pages = np;
            v->edge_pages = ep;
            v->out_pages = op;
            v->name_pages = nap;
            v->fp_pages = fpp;
            return 1;
        }
    }
    munmap(m, (size_t)st.st_size);
    close(fd);
    return 0;
}

static int graph_view_open(RefGraphView *v)
{
    char path[4096];
    graph_cache_path(path, sizeof path);
    return graph_view_open_internal(path, v, 1);
}

static int graph_view_open_path(const char *path, RefGraphView *v)
{
    return graph_view_open_internal(path, v, 0);
}

static void graph_cache_current_path(char *out, size_t cap)
{
    graph_cache_path(out, cap);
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

static const RefGraphNode *graph_view_node_at(const RefGraphView *v, uint64_t i)
{
    if (!v || !v->hdr || i >= v->hdr->nnodes)
        return NULL;
    uint64_t pg = i / v->hdr->page_size_nodes;
    uint64_t off = i % v->hdr->page_size_nodes;
    if (pg >= v->node_pages)
        return NULL;
    const RefGraphPage *p = &v->pages[pg];
    return (const RefGraphNode *)(v->map + p->off) + off;
}

static const RefGraphEdge *graph_view_edge_at(const RefGraphView *v, uint64_t i)
{
    if (!v || !v->hdr || i >= v->hdr->nedges)
        return NULL;
    uint64_t pg = i / v->hdr->page_size_edges;
    uint64_t off = i % v->hdr->page_size_edges;
    if (pg >= v->edge_pages)
        return NULL;
    const RefGraphPage *p = &v->pages[v->node_pages + pg];
    return (const RefGraphEdge *)(v->map + p->off) + off;
}

static const RefGraphOutEnt *graph_view_out_at(const RefGraphView *v, uint64_t i)
{
    if (!v || !v->hdr || i >= v->hdr->nedges)
        return NULL;
    uint64_t pg = i / v->hdr->page_size_out;
    uint64_t off = i % v->hdr->page_size_out;
    if (pg >= v->out_pages)
        return NULL;
    const RefGraphPage *p = &v->pages[v->node_pages + v->edge_pages + pg];
    return (const RefGraphOutEnt *)(v->map + p->off) + off;
}

static const SimFpRec *graph_view_fp_at(const RefGraphView *v, uint64_t i)
{
    if (!v || !v->hdr || i >= v->hdr->nfp)
        return NULL;
    uint64_t pg = i / v->hdr->page_size_fps;
    uint64_t off = i % v->hdr->page_size_fps;
    if (pg >= v->fp_pages)
        return NULL;
    uint64_t start = v->node_pages + v->edge_pages + v->out_pages + v->name_pages + pg;
    const RefGraphPage *p = &v->pages[start];
    return (const SimFpRec *)(v->map + p->off) + off;
}

static int graph_view_name_copy(const RefGraphView *v, uint64_t off, uint64_t len,
                                char *out, size_t cap)
{
    if (!v || !v->hdr || !out || off > v->hdr->name_bytes
        || len > v->hdr->name_bytes - off)
        return 0;
    if (len > cap)
        len = cap;
    uint64_t done = 0;
    while (done < len) {
        uint64_t pos = off + done;
        uint64_t pg = pos / v->hdr->page_size_names;
        uint64_t local = pos % v->hdr->page_size_names;
        if (pg >= v->name_pages)
            return 0;
        uint64_t base = v->node_pages + v->edge_pages + v->out_pages + pg;
        const RefGraphPage *p = &v->pages[base];
        if (local >= p->bytes)
            return 0;
        uint64_t take = p->bytes - local;
        if (take > len - done) take = len - done;
        memcpy(out + done, v->map + p->off + local, (size_t)take);
        done += take;
    }
    return 1;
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
    size_t lo = 0, hi = (size_t)v->hdr->nnodes;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        const RefGraphNode *n = graph_view_node_at(v, mid);
        if (!n) return NULL;
        if (n->va < va) lo = mid + 1; else hi = mid;
    }
    if (lo < v->hdr->nnodes) {
        const RefGraphNode *n = graph_view_node_at(v, lo);
        if (n && n->va == va) return n;
    }
    return NULL;
}

static void graph_emit_node_name_view(Buf *out, const RefGraphView *v, const RefGraphNode *n)
{
    if (n->kind == TGT_FUNCTION && n->name_len == 0) {
        char tmp[32];
        int k = snprintf(tmp, sizeof tmp, "sub_%llx", (unsigned long long)n->va);
        buf_json_str(out, (const uint8_t *)tmp, (size_t)k);
    } else if (n->name_len && n->name_off + n->name_len <= v->hdr->name_bytes) {
        char namebuf[512];
        size_t len = n->name_len < sizeof namebuf ? n->name_len : sizeof namebuf;
        if (graph_view_name_copy(v, n->name_off, len, namebuf, sizeof namebuf))
            buf_json_str(out, (const uint8_t *)namebuf, len);
        else
            buf_json_str(out, (const uint8_t *)"", 0);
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
        || role_id == GR_INDIRECT_CALL || role_id == GR_VIRTUAL_CALL
        || role_id == GR_DEPENDENCY_IMPORT) {
        const char *cs = call_confidence_str((uint8_t)((e->info >> 28) & 3u));
        buf_key(out, "confidence", &f);
        buf_json_cstr(out, cs, strlen(cs));
    }
    if (role_id == GR_VIRTUAL_CALL) {
        buf_dec_field(out, "vtable_slot", e->reserved, &f);
        if (e->aux)
            buf_hex_field(out, "vtable", e->aux, &f);
    }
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
    case TGT_IMPORT: return "import";
    case TGT_LIBRARY: return "library";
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
        const RefGraphNode *n = graph_view_node_at(&v, i);
        if (n && n->kind < 16) counts[n->kind]++;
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
    buf_lit(out, ",\"imports\":");
    buf_dec(out, counts[TGT_IMPORT]);
    buf_lit(out, ",\"fingerprints\":");
    buf_dec(out, v.hdr->nfp);
    buf_lit(out, ",\"pages\":");
    buf_dec(out, v.hdr->node_pages + v.hdr->edge_pages + v.hdr->out_pages
                + v.hdr->name_pages + v.hdr->fp_pages);
    buf_lit(out, ",\"node_pages\":");
    buf_dec(out, v.hdr->node_pages);
    buf_lit(out, ",\"edge_pages\":");
    buf_dec(out, v.hdr->edge_pages);
    buf_lit(out, ",\"fp_pages\":");
    buf_dec(out, v.hdr->fp_pages);
    buf_lit(out, ",\"paged\":true");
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
            } else if (import_find_slot(va)) {
                const RexImportSlot *imp = import_find_slot(va);
                kind = TGT_IMPORT;
                name = imp->name;
                name_len = imp->name_len;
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
        size_t nn = (size_t)v.hdr->nedges;
        size_t lo = 0, hi = nn;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            const RefGraphEdge *e = graph_view_edge_at(&v, mid);
            if (!e) break;
            if (e->target < va) lo = mid + 1; else hi = mid;
        }
        int in_trunc = 0;
        for (size_t i = lo; i < nn; ++i) {
            const RefGraphEdge *e = graph_view_edge_at(&v, i);
            if (!e || e->target != va) break;
            if (rows >= limit) { in_trunc = 1; break; }
            if (rows) buf_ch(out, ',');
            graph_emit_edge(out, &v, e);
            rows++;
        }
        buf_lit(out, "],\"outgoing\":[");
        rows = 0;
        size_t no = nn;
        lo = 0; hi = no;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            const RefGraphOutEnt *oe = graph_view_out_at(&v, mid);
            if (!oe) break;
            if (oe->owner < va) lo = mid + 1; else hi = mid;
        }
        int out_trunc = 0;
        for (size_t i = lo; i < no; ++i) {
            const RefGraphOutEnt *oe = graph_view_out_at(&v, i);
            if (!oe || oe->owner != va) break;
            if (rows >= limit) { out_trunc = 1; break; }
            if (rows) buf_ch(out, ',');
            graph_emit_edge(out, &v, graph_view_edge_at(&v, oe->edge_idx));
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
        const RefGraphNode *n = graph_view_node_at(&v, i);
        if (!n) continue;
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
