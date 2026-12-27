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
        { FUNC_SRC_RELOC, "reloc" },
        { FUNC_SRC_DATA, "data" },
        { FUNC_SRC_VTABLE, "vtable" },
        { FUNC_SRC_GO, "gopclntab" },
        { FUNC_SRC_ADDR, "address" },
        { FUNC_SRC_GAP, "gap" },
        { FUNC_SRC_PDATA, "pdata" },
        { FUNC_SRC_FUNCSTARTS, "function_starts" },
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
    if (plt_name_for_va(target, &st, &en, nm, nl))
        return 1;
    if (G.image_format == IMAGE_FMT_PE || G.image_format == IMAGE_FMT_MACHO) {
        if (pe_export_name_for_va(target, nm, nl))
            return 1;
    }
    const RexImportSlot *imp = import_find_slot(target);
    if (imp && imp->name && imp->name_len) {
        *nm = imp->name;
        *nl = imp->name_len;
        return 1;
    }
    return 0;
}

static void emit_calls_limit(Buf *out, const CFG *cfg, size_t max)
{
    buf_ch(out, '[');
    for (size_t i = 0; i < cfg->ncalls && i < max; ++i) {
        const RCall *c = &cfg->calls[i];
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int f = 1;
        buf_hex_field(out, "site", c->site, &f);
        if (c->direct) {
            buf_hex_field(out, "target", c->target, &f);
            buf_key(out, "kind", &f);
            buf_json_cstr(out, c->tail ? "tail_call" : "call", c->tail ? 9 : 4);
            buf_key(out, "confidence", &f);
            buf_json_cstr(out, "exact", 5);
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
            buf_key(out, "confidence", &f);
            buf_json_cstr(out, "exact", 5);
            buf_key(out, "name", &f);
            buf_json_str(out, c->name, c->name_len);
        } else {
            buf_key(out, "kind", &f);
            buf_json_cstr(out, "indirect", 8);
            buf_key(out, "confidence", &f);
            buf_json_cstr(out, "unknown", 7);
            buf_bool_field(out, "unresolved", 1, &f);
            buf_key(out, "reason", &f);
            buf_json_cstr(out, "unresolved_indirect", 19);
        }
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
}

static void emit_calls(Buf *out, const CFG *cfg)
{
    emit_calls_limit(out, cfg, SIZE_MAX);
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

static int cfg_emit_unresolved_evidence(Buf *out, const CFG *cfg, int *first)
{
    size_t active = 0;
    for (size_t i = 0; i < cfg->nunresolved_jumps; ++i)
        if (!cfg->unresolved_jumps[i].resolved)
            active++;
    if (!active && !cfg->unresolved_truncated)
        return 0;
    buf_key(out, "unresolved_jump_sites", first);
    buf_ch(out, '[');
    int emitted = 0;
    for (size_t i = 0; i < cfg->nunresolved_jumps && emitted < 64; ++i) {
        const RUnresolvedJump *u = &cfg->unresolved_jumps[i];
        if (u->resolved)
            continue;
        if (emitted) buf_ch(out, ',');
        emitted++;
        buf_ch(out, '{');
        int uf = 1;
        buf_hex_field(out, "site", u->site, &uf);
        buf_hex_field(out, "block", u->block, &uf);
        buf_key(out, "mnemonic", &uf);
        buf_json_cstr(out, u->mnemonic, strlen(u->mnemonic));
        buf_key(out, "operands", &uf);
        buf_json_cstr(out, u->operands, strlen(u->operands));
        buf_key(out, "reason", &uf);
        buf_json_cstr(out, u->reason, strlen(u->reason));
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    if (cfg->unresolved_truncated)
        buf_bool_field(out, "unresolved_jumps_truncated", 1, first);
    return 1;
}

static int cfg_block_order_compare(const void *a, const void *b)
{
    const RBlock *ra = a, *rb = b;
    if (ra->start < rb->start) return -1;
    if (ra->start > rb->start) return 1;
    return 0;
}

static void emit_cfg_json(Buf *out, const RexFunc *f, const CFG *cfg,
                          uint64_t block_cursor, uint64_t block_limit)
{
    if (block_limit == 0)
        block_limit = 128;
    size_t start_idx = 0;
    if (block_cursor) {
        size_t lo = 0, hi = cfg->nblocks;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (cfg->blocks[mid].start < block_cursor) lo = mid + 1;
            else hi = mid;
        }
        start_idx = lo;
    }
    size_t emit_count = cfg->nblocks > start_idx ? cfg->nblocks - start_idx : 0;
    if (emit_count > (size_t)block_limit)
        emit_count = (size_t)block_limit;
    int has_more = start_idx + emit_count < cfg->nblocks;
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
    buf_dec_field(out, "blocks_total", cfg->nblocks, &first);
    buf_dec_field(out, "blocks_offset", start_idx, &first);
    buf_dec_field(out, "blocks_emitted", emit_count, &first);
    if (has_more) {
        buf_key(out, "next_cursor", &first);
        buf_hex_str(out, cfg->blocks[start_idx + emit_count].start);
    }
    buf_bool_field(out, "blocks_truncated", has_more, &first);
    buf_key(out, "blocks", &first);
    buf_ch(out, '[');
    for (size_t i = 0; i < emit_count; ++i) {
        const RBlock *b = &cfg->blocks[start_idx + i];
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
        for (size_t eh = 0; eh < cfg->neh_edges; ++eh) {
            const REhEdge *ee = &cfg->eh_edges[eh];
            if (ee->call_site < b->start || ee->call_site >= b->end)
                continue;
            if (!edge_first) buf_ch(out, ',');
            edge_first = 0;
            buf_ch(out, '{');
            int ef = 1;
            buf_hex_field(out, "target", ee->landing_pad, &ef);
            buf_key(out, "kind", &ef);
            buf_json_cstr(out, "eh_call_site", 12);
            buf_ch(out, '}');
            buf_ch(out, ',');
            buf_ch(out, '{');
            ef = 1;
            buf_hex_field(out, "target", ee->landing_pad, &ef);
            buf_key(out, "kind", &ef);
            const char *ek = ee->cleanup ? "eh_cleanup" : "eh_landing_pad";
            buf_json_cstr(out, ek, strlen(ek));
            buf_ch(out, '}');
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
    if (cfg->neh_edges) {
        buf_key(out, "eh_edges", &first);
        buf_ch(out, '[');
        for (size_t eh = 0; eh < cfg->neh_edges; ++eh) {
            const REhEdge *ee = &cfg->eh_edges[eh];
            if (eh) buf_ch(out, ',');
            buf_ch(out, '{');
            int ef = 1;
            buf_hex_field(out, "call_site", ee->call_site, &ef);
            buf_hex_field(out, "range_start", ee->range_start, &ef);
            buf_hex_field(out, "range_end", ee->range_end, &ef);
            buf_hex_field(out, "landing_pad", ee->landing_pad, &ef);
            buf_dec_field(out, "action", ee->action, &ef);
            if (ee->type_index)
                buf_i64_field(out, "type_index", ee->type_index, &ef);
            buf_bool_field(out, "cleanup", ee->cleanup, &ef);
            buf_key(out, "role", &ef);
            const char *role = ee->cleanup ? "eh_cleanup" : "eh_landing_pad";
            buf_json_cstr(out, role, strlen(role));
            buf_ch(out, '}');
        }
        buf_ch(out, ']');
    }
    buf_key(out, "calls", &first);
    emit_calls(out, cfg);
    buf_dec_field(out, "jump_tables", cfg->njtables, &first);
    buf_key(out, "stop_reason", &first);
    buf_json_cstr(out, cfg->stop_reason, strlen(cfg->stop_reason));
    buf_bool_field(out, "indirect_calls", cfg->has_indirect_call, &first);
    buf_bool_field(out, "unresolved_jumps", cfg->has_unresolved_jump, &first);
    cfg_emit_unresolved_evidence(out, cfg, &first);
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
        emit_demangled_field(out, nm, nl, &ff);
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
    if (name_len > 0 || G.funcs_expanded)
        return 0; /* filtered/expanded queries use the complete function table path */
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

static int func_name_matches(const uint8_t *fn, size_t fl, const uint8_t *q,
                             size_t ql, int substring, int ignore_case)
{
    if (!ql)
        return 1;
    if (!fn || !fl)
        return 0;
    if (!substring) {
        if (fl != ql)
            return 0;
        if (!ignore_case)
            return memcmp(fn, q, ql) == 0;
        for (size_t i = 0; i < ql; ++i) {
            uint8_t a = fn[i], b = q[i];
            if (a >= 'A' && a <= 'Z') a = (uint8_t)(a + 32);
            if (b >= 'A' && b <= 'Z') b = (uint8_t)(b + 32);
            if (a != b)
                return 0;
        }
        return 1;
    }
    return imp_name_contains(fn, fl, q, ql, ignore_case);
}

static int emit_funcs_query(Buf *out, uint64_t cursor, uint64_t limit, const uint8_t *name,
                            size_t name_len, int discover, int substring,
                            int ignore_case)
{
    if (limit == 0 || limit > AN_MAX_PAGE)
        return AN_ERR_ARGS;
    if (!discover && !substring && !ignore_case
        && G.image_format == IMAGE_FMT_ELF && G.arch == REX_ARCH_X86_64
        && G.e_type != 1 && emit_funcs_query_fast(out, cursor, limit, name, name_len))
        return AN_OK;
    ensure_funcs_loaded();
    if (discover && !G.funcs_expanded)
        ensure_functions_expanded();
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
        if (name_len > 0
            && !func_name_matches(f->name, f->name_len, name, name_len,
                                  substring, ignore_case)) {
            i++;
            continue;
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
        if (f->name && f->name_len)
            emit_demangled_field(out, f->name, f->name_len, &ff);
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
        if (func_name_matches(f->name, f->name_len, name, name_len,
                              substring, ignore_case))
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

static int emit_func_query(Buf *out, uint64_t va, int full_cfg,
                           uint64_t block_cursor, uint64_t block_limit)
{
    RexFunc fcopy;
    if (!fast_resolve_func(va, &fcopy, 1))
        return AN_ERR_NOT_FOUND;
    if (full_cfg && (block_limit == 0 || block_limit > AN_MAX_PAGE))
        return AN_ERR_ARGS;
    uint64_t start = fcopy.addr;
    uint64_t end = fcopy.end;
    CFG cfg;
    if (!cfg_parse(start, end, &cfg)) {
        cfg_free(&cfg);
        return AN_ERR_NOT_FOUND;
    }
    if (fcopy.end == 0) fcopy.end = cfg.computed_end;
    if (full_cfg) {
        if (cfg.nblocks > 1)
            qsort(cfg.blocks, cfg.nblocks, sizeof *cfg.blocks, cfg_block_order_compare);
        emit_cfg_json(out, &fcopy, &cfg, block_cursor, block_limit);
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
        if (fcopy.name && fcopy.name_len)
            emit_demangled_field(out, fcopy.name, fcopy.name_len, &first);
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
        if (cfg.neh_edges)
            buf_dec_field(out, "eh_edges", cfg.neh_edges, &first);
        buf_key(out, "call_targets", &first);
        emit_calls_limit(out, &cfg, 128);
        if (cfg.ncalls > 128) buf_bool_field(out, "call_targets_truncated", 1, &first);
        buf_key(out, "stop_reason", &first);
        buf_json_cstr(out, cfg.stop_reason, strlen(cfg.stop_reason));
        buf_bool_field(out, "indirect_calls", cfg.has_indirect_call, &first);
        buf_bool_field(out, "unresolved_jumps", cfg.has_unresolved_jump, &first);
        cfg_emit_unresolved_evidence(out, &cfg, &first);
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
    uint64_t vtable;
    uint32_t slot;
    uint8_t has_target;
    uint8_t tail;
    uint8_t import;
    uint8_t indirect_resolved;
    uint8_t suppressed;
    uint8_t confidence;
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
                e.confidence = ICONF_EXACT;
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
                e.confidence = ICONF_EXACT;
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
        VCallResult vcalls;
        if (analysis_resolve_indirect_calls(&cfg, node.addr, &vcalls) == AN_OK) {
            for (size_t vi = 0; vi < vcalls.nitems; ++vi) {
                const VCallEdge *ve = &vcalls.items[vi];
                if (!ve->target || !ve->site)
                    continue;
                if (nedges >= sizeof edges / sizeof edges[0]) { truncated = 1; break; }
                GraphEdge e;
                memset(&e, 0, sizeof e);
                e.from = node.addr;
                e.site = ve->site;
                e.has_target = 1;
                e.to = ve->target;
                e.indirect_resolved = 1;
                e.confidence = ve->confidence;
                e.vtable = ve->vtable;
                e.slot = ve->slot;
                for (size_t ex = 0; ex < nedges; ++ex) {
                    GraphEdge *oe = &edges[ex];
                    if (oe->from == e.from && oe->site == e.site
                        && !oe->has_target && !oe->import)
                        oe->suppressed = 1;
                }
                int found = -1;
                for (size_t ni = 0; ni < nnodes; ++ni)
                    if (nodes[ni].addr == ve->target && !nodes[ni].import) { found = (int)ni; break; }
                if (found < 0) {
                    if (nnodes >= limit || nnodes >= 2048) {
                        truncated = 1;
                    } else {
                        GraphNode *nn = &nodes[nnodes++];
                        memset(nn, 0, sizeof *nn);
                        nn->addr = ve->target;
                        nn->depth = node.depth + 1;
                    }
                }
                edges[nedges++] = e;
            }
            analysis_vcall_result_free(&vcalls);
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
    int emitted_edge = 0;
    for (size_t i = 0; i < nedges; ++i) {
        const GraphEdge *e = &edges[i];
        if (e->suppressed) continue;
        if (emitted_edge) buf_ch(out, ',');
        emitted_edge++;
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
            buf_key(out, "confidence", &ef);
            buf_json_cstr(out, "unknown", 7);
            buf_bool_field(out, "unresolved", 1, &ef);
            buf_key(out, "reason", &ef);
            buf_json_cstr(out, "unresolved_indirect", 19);
        } else if (e->indirect_resolved) {
            if (e->confidence == ICONF_VTABLE)
                buf_json_cstr(out, "virtual_call", 12);
            else
                buf_json_cstr(out, "resolved_indirect_call", 22);
        } else if (e->tail) {
            buf_json_cstr(out, "tail_call", 9);
        } else {
            buf_json_cstr(out, "call", 4);
        }
        if (e->has_target && e->confidence) {
            buf_key(out, "confidence", &ef);
            const char *cs = call_confidence_str(e->confidence);
            buf_json_cstr(out, cs, strlen(cs));
        }
        if (e->vtable) {
            buf_hex_field(out, "vtable", e->vtable, &ef);
            buf_dec_field(out, "vtable_slot", e->slot, &ef);
        }
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_bool_field(out, "truncated", truncated, &first);
    buf_ch(out, '}');
    return AN_OK;
}


/* Shared named-target resolution for callers/caller_args/refs:
   exact import, exact function, then case-insensitive exact, then substring. */
static int resolve_named_target(const uint8_t *name, size_t name_len,
                                uint64_t *va_out, const RexImportSlot **imp_out,
                                RexFunc *func_out, int *is_import_out)
{
    if (va_out) *va_out = 0;
    if (imp_out) *imp_out = NULL;
    if (is_import_out) *is_import_out = 0;
    if (!name || !name_len)
        return 0;
    ensure_imports_loaded();
    const RexImportSlot *s = import_find_name_exact(name, name_len, 0);
    if (s) {
        if (imp_out) *imp_out = s;
        if (is_import_out) *is_import_out = 1;
        if (va_out) *va_out = s->has_va ? s->va : (s->has_stub ? s->stub : 0);
        return 1;
    }
    ensure_funcs_loaded();
    for (int pass = 0; pass < 2; ++pass) {
        int ci = pass == 1;
        for (size_t i = 0; i < G.nfuncs; ++i) {
            const RexFunc *f = &G.funcs[i];
            if (!f->name || !f->name_len)
                continue;
            if (func_name_matches(f->name, f->name_len, name, name_len, 0, ci)) {
                if (func_out) *func_out = *f;
                if (va_out) *va_out = f->addr;
                return 1;
            }
        }
    }
    s = import_find_name_exact(name, name_len, 1);
    if (!s)
        s = import_find_name_substr(name, name_len, 1);
    if (s) {
        if (imp_out) *imp_out = s;
        if (is_import_out) *is_import_out = 1;
        if (va_out) *va_out = s->has_va ? s->va : (s->has_stub ? s->stub : 0);
        return 1;
    }
    for (size_t i = 0; i < G.nfuncs; ++i) {
        const RexFunc *f = &G.funcs[i];
        if (!f->name || !f->name_len)
            continue;
        if (func_name_matches(f->name, f->name_len, name, name_len, 1, 1)) {
            if (func_out) *func_out = *f;
            if (va_out) *va_out = f->addr;
            return 1;
        }
    }
    return 0;
}

static int insn_mem_ref_target(const cs_insn *ci, uint64_t *out)
{
    if (!ci || !ci->detail || !arch_is_x86())
        return 0;
    const cs_x86 *x = &ci->detail->x86;
    for (uint8_t i = 0; i < x->op_count; ++i) {
        const cs_x86_op *op = &x->operands[i];
        if (op->type != X86_OP_MEM)
            continue;
        uint64_t t = 0;
        if (op->mem.base == X86_REG_RIP)
            t = (uint64_t)(ci->address + ci->size + (uint64_t)op->mem.disp);
        else if (op->mem.base == X86_REG_INVALID
                 && op->mem.index == X86_REG_INVALID)
            t = (uint64_t)op->mem.disp;
        if (t) {
            *out = t;
            return 1;
        }
    }
    return 0;
}

typedef struct {
    uint64_t start;
    uint64_t end;
    int loaded;
    CFG cfg;
} CallerCfgCache;

static void caller_cfg_cache_reset(CallerCfgCache *c)
{
    if (c->loaded)
        cfg_free(&c->cfg);
    memset(c, 0, sizeof *c);
}

static int caller_cfg_get(CallerCfgCache *c, uint64_t start, uint64_t end)
{
    if (c->loaded && c->start == start && c->end == end)
        return 1;
    if (c->loaded)
        cfg_free(&c->cfg);
    memset(c, 0, sizeof *c);
    c->start = start;
    c->end = end;
    RexFunc ff;
    if (!fast_resolve_func(start, &ff, 0))
        return 0;
    uint64_t fend = end ? end : (ff.end > start ? ff.end : 0);
    if (fend <= start)
        return 0;
    if (!cfg_parse(start, fend, &c->cfg) || c->cfg.nblocks == 0
        || c->cfg.ninsns == 0) {
        cfg_free(&c->cfg);
        return 0;
    }
    c->loaded = 1;
    return 1;
}

/* Decode a NUL/nonprintable-terminated ASCII or UTF-16LE string at a VA. */
static int caller_decode_string(uint64_t va, char *out, size_t cap,
                                size_t *len_out, const char **enc_out)
{
    uint64_t off = 0, avail = 0;
    if (!va || !va_to_file(va, &off, &avail) || avail < 4 || !G.map)
        return 0;
    const uint8_t *p = G.map + off;
    size_t max = avail < 512 ? (size_t)avail : 512;
    size_t n = 0;
    while (n < max && p[n] >= 0x20 && p[n] <= 0x7e)
        n++;
    if (n >= 4) {
        size_t take = n;
        if (take >= cap) take = cap - 1;
        memcpy(out, p, take);
        out[take] = 0;
        *len_out = take;
        if (enc_out) *enc_out = "ascii";
        return 1;
    }
    if (avail >= 8) {
        size_t chars = 0;
        while (chars < max / 2 && p[chars * 2] >= 0x20
               && p[chars * 2] <= 0x7e && p[chars * 2 + 1] == 0)
            chars++;
        if (chars >= 4) {
            size_t take = chars;
            if (take >= cap) take = cap - 1;
            for (size_t i = 0; i < take; ++i)
                out[i] = (char)p[i * 2];
            out[take] = 0;
            *len_out = take;
            if (enc_out) *enc_out = "utf16le";
            return 1;
        }
    }
    return 0;
}

static int site_in_plt_range(uint64_t site)
{
    load_plts();
    size_t lo = 0, hi = G.nplts;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (G.plts[mid].stub <= site) lo = mid + 1; else hi = mid;
    }
    if (lo == 0)
        return 0;
    const RexPlt *p = &G.plts[lo - 1];
    uint64_t end = p->end > p->stub ? p->end : p->stub + 16;
    return site >= p->stub && site < end;
}

__attribute__((noinline)) static int emit_callers_query(Buf *out, uint64_t va, uint64_t cursor,
                              uint64_t limit, const uint8_t *name,
                              size_t name_len)
{
    if (limit == 0) limit = 64;
    if (limit > 256) limit = 256;
    RexFunc targetf;
    memset(&targetf, 0, sizeof targetf);
    const RexImportSlot *imp = NULL;
    int is_import = 0;
    if (!va && name_len > 0) {
        if (!resolve_named_target(name, name_len, &va, &imp, &targetf, &is_import))
            return AN_ERR_NOT_FOUND;
    } else if (va) {
        imp = import_find_slot(va);
        if (!imp)
            imp = import_find_stub(va);
        if (imp) {
            is_import = 1;
            if (imp->has_va)
                va = imp->va;
            else if (imp->has_stub)
                va = imp->stub;
        }
    }
    uint64_t tstart = 0, tend = 0;
    if (is_import && imp) {
        tstart = imp->has_va ? imp->va : imp->stub;
    } else {
        if (!fast_resolve_func(va, &targetf, 1))
            return AN_ERR_NOT_FOUND;
        tstart = targetf.addr;
        tend = targetf.end;
    }
    load_sections();
    load_phdrs();
    if (!cfg_ensure_handle())
        return AN_ERR_OOM;

    buf_ch(out, '{');
    int first = 1;
    buf_dec_field(out, "schema_version", 1, &first);
    buf_hex_field(out, "target", tstart, &first);
    if (tend > tstart) {
        buf_hex_field(out, "end", tend, &first);
        buf_hex_field(out, "size", tend - tstart, &first);
    }
    if (is_import && imp) {
        buf_key(out, "target_kind", &first);
        buf_json_cstr(out, "import", 6);
        buf_key(out, "name", &first);
        if (imp->name && imp->name_len)
            buf_json_str(out, imp->name, imp->name_len);
        else
            buf_lit(out, "\"\"");
        if (imp->library && imp->library_len)
            buf_str_field(out, "library", imp->library, imp->library_len, &first);
        if (imp->has_va)
            buf_hex_field(out, "slot", imp->va, &first);
        if (imp->has_stub)
            buf_hex_field(out, "stub", imp->stub, &first);
        if (imp->has_ordinal)
            buf_dec_field(out, "ordinal", imp->ordinal, &first);
        if (imp->has_hint)
            buf_dec_field(out, "hint", imp->hint, &first);
        buf_bool_field(out, "symbol", 1, &first);
    } else {
        buf_key(out, "target_kind", &first);
        buf_json_cstr(out, "function", 8);
        buf_key(out, "name", &first);
        emit_func_name(out, &targetf);
        buf_bool_field(out, "symbol", targetf.name != NULL && targetf.name_len > 0, &first);
    }
    buf_key(out, "items", &first);
    buf_ch(out, '[');

    uint64_t budget = 16ull * 1024 * 1024;
    uint64_t scanned = 0;
    uint64_t emitted = 0;
    uint64_t last_site = 0;
    int has_more = 0;
    int scan_limited = 0;
    int decoder_error = 0;
    uint64_t resynced = 0;
    uint64_t imp_va = (is_import && imp) ? (imp->has_va ? imp->va : 0) : 0;
    uint64_t imp_stub = (is_import && imp && imp->has_stub) ? imp->stub : 0;
    if (G.sec_valid && G.secs) {
        for (size_t si = 0; si < G.shnum && !has_more && !decoder_error; ++si) {
            const RexSec *sec = &G.secs[si];
            if (!(sec->flags & 4) || !(sec->flags & 2))
                continue;
            if (sec->type == 8 || sec->size < 1 || sec->off > G.size
                || sec->size > G.size - sec->off)
                continue;
            if (scanned >= budget) { scan_limited = 1; break; }
            uint64_t avail = sec->size;
            if (avail > budget - scanned) avail = budget - scanned;
            const uint8_t *ptr = G.map + sec->off;
            size_t left = (size_t)avail;
            uint64_t addr = sec->addr;
            size_t resync_step = 1;
            if (G.arch == REX_ARCH_ARM)
                resync_step = arm_thumb_at(sec->addr) ? 2 : 4;
            else if (G.arch == REX_ARCH_AARCH64)
                resync_step = 4;
            while (left > 0) {
                uint64_t site = addr;
                uint64_t before_left = left;
                if (!cs_disasm_iter(G.cfg_handle, &ptr, &left, &addr, G.cfg_insn)) {
                    resynced++;
                    if (left <= resync_step) { left = 0; break; }
                    ptr += resync_step;
                    left -= resync_step;
                    addr += resync_step;
                    if (scanned + resync_step > budget) { scan_limited = 1; break; }
                    scanned += resync_step;
                    continue;
                }
                scanned += before_left - left;
                const cs_insn *ci = G.cfg_insn;
                int is_call = arch_insn_is_call(ci);
                int is_jump = arch_insn_is_jump(ci) && arch_insn_is_uncond_jmp(ci);
                if (!ci->detail || (!is_call && !is_jump))
                    continue;
                if (is_import && site_in_plt_range(site))
                    continue;
                uint64_t tgt = 0;
                int matched = 0, via_stub = 0;
                if (is_import && imp) {
                    if (arch_insn_imm_target(ci, &tgt)
                        && imp_stub && (tgt == imp_stub
                                        || (tgt & ~1ull) == imp_stub)) {
                        matched = 1;
                        via_stub = 1;
                    }
                    if (!matched && imp_va) {
                        uint64_t memt = 0;
                        if (insn_mem_ref_target(ci, &memt) && memt == imp_va) {
                            matched = 1;
                            tgt = imp_va;
                        }
                    }
                    if (!matched)
                        continue;
                } else {
                    if (!arch_insn_imm_target(ci, &tgt))
                        continue;
                    if (tgt != tstart && (tgt & ~1ull) != tstart) continue;
                    matched = 1;
                }
                if (!matched || site <= cursor)
                    continue;
                if (emitted >= limit) {
                    has_more = 1;
                    break;
                }
                RexFunc callerf;
                const uint8_t *cname = NULL;
                size_t cname_len = 0;
                uint64_t caddr = site;
                int csym = 0;
                if (fast_resolve_func(site, &callerf, 1)) {
                    caddr = callerf.addr;
                    cname = callerf.name;
                    cname_len = callerf.name_len;
                    csym = cname != NULL && cname_len > 0;
                }
                if (emitted) buf_ch(out, ',');
                buf_ch(out, '{');
                int f = 1;
                buf_hex_field(out, "site", site, &f);
                buf_hex_field(out, "caller", caddr, &f);
                buf_key(out, "caller_name", &f);
                if (cname && cname_len)
                    buf_json_str(out, cname, cname_len);
                else {
                    char synthetic[32];
                    snprintf(synthetic, sizeof synthetic, "sub_%llx",
                             (unsigned long long)caddr);
                    buf_json_cstr(out, synthetic, strlen(synthetic));
                }
                buf_bool_field(out, "symbol", csym, &f);
                buf_hex_field(out, "target", tgt, &f);
                buf_key(out, "kind", &f);
                if (is_import && imp) {
                    const char *kn = is_call ? "import_call" : "tail_import_call";
                    buf_json_cstr(out, kn, strlen(kn));
                    buf_bool_field(out, "import", 1, &f);
                    if (imp->name && imp->name_len)
                        buf_str_field(out, "name", imp->name, imp->name_len, &f);
                    if (imp->library && imp->library_len)
                        buf_str_field(out, "library", imp->library, imp->library_len, &f);
                    if (imp->has_va)
                        buf_hex_field(out, "slot", imp->va, &f);
                    if (imp->has_stub)
                        buf_hex_field(out, "stub", imp->stub, &f);
                    buf_key(out, "confidence", &f);
                    buf_json_cstr(out, "exact", 5);
                    buf_key(out, "via", &f);
                    buf_json_cstr(out, via_stub ? "stub" : "slot", 4);
                } else {
                    buf_json_cstr(out, is_call ? "call" : "tail_call",
                                  is_call ? 4 : 9);
                }
                buf_ch(out, '}');
                last_site = site;
                emitted++;
            }
            if (scanned >= budget && left > 0) scan_limited = 1;
        }
    }
    buf_ch(out, ']');
    buf_dec_field(out, "count", emitted, &first);
    if (resynced)
        buf_dec_field(out, "resynced_bytes", resynced, &first);
    if (has_more) {
        buf_key(out, "next_cursor", &first);
        buf_hex_str(out, last_site);
    }
    buf_key(out, "stop_reason", &first);
    if (has_more)
        buf_json_cstr(out, "page_limit", 10);
    else if (decoder_error)
        buf_json_cstr(out, "decoder_error", 13);
    else if (scan_limited)
        buf_json_cstr(out, "scan_limit", 10);
    else
        buf_json_cstr(out, "end", 3);
    buf_ch(out, '}');
    return AN_OK;
}

/* ------------------------------------------------------------ caller_args */

enum {
    ARGV_UNKNOWN = 0,
    ARGV_CONST,
    ARGV_STRING,
    ARGV_STACK,
};

typedef struct {
    uint8_t kind;
    uint8_t width;
    uint64_t value;
    int64_t stack_off;
    char text[164];
    size_t text_len;
    const char *encoding;
} CallerArgVal;

typedef struct {
    int active;
    int arg_index;
    int cur_reg;
} CallerTrack;

static int caller_reg_caller_saved(int canon)
{
    return canon == 0 || canon == 2 || canon == 3 || canon == 4 || canon == 5
        || canon == 8 || canon == 9 || canon == 10 || canon == 11;
}

static void caller_arg_set_const(CallerArgVal *v, uint64_t value, uint8_t width)
{
    v->kind = ARGV_CONST;
    v->value = value;
    v->width = width;
    v->text_len = 0;
}

static void caller_arg_set_ptr(CallerArgVal *v, uint64_t value, uint8_t width)
{
    size_t sl = 0;
    const char *enc = NULL;
    if (caller_decode_string(value, v->text, sizeof v->text, &sl, &enc)) {
        v->kind = ARGV_STRING;
        v->value = value;
        v->width = width;
        v->text_len = sl;
        v->encoding = enc;
        return;
    }
    caller_arg_set_const(v, value, width);
}

static int caller_args_block_pos(const CFG *cfg, uint64_t site,
                                 size_t *bi_out, uint32_t *k_out)
{
    for (size_t bi = 0; bi < cfg->nblocks; ++bi) {
        const RBlock *b = &cfg->blocks[bi];
        if (site < b->start || site >= b->end)
            continue;
        for (uint32_t k = 0; k < b->insn_count; ++k) {
            if (cfg->insns[b->first_insn + k].va == site) {
                *bi_out = bi;
                *k_out = k;
                return 1;
            }
        }
    }
    return 0;
}

typedef struct {
    uint64_t va;
    int is_import;
} CallerHit;

static void caller_args_recover(CallerCfgCache *cache, uint64_t site,
                                const int *arg_regs, int nargs,
                                CallerArgVal *vals)
{
    for (int i = 0; i < nargs; ++i)
        memset(&vals[i], 0, sizeof vals[i]);
    RexFunc f;
    if (!fast_resolve_func(site, &f, 1) || !f.addr)
        return;
    if (!caller_cfg_get(cache, f.addr, f.end))
        return;
    const CFG *cfg = &cache->cfg;
    size_t bi = 0;
    uint32_t k = 0;
    if (!caller_args_block_pos(cfg, site, &bi, &k))
        return;
    CallerTrack tr[6];
    for (int i = 0; i < nargs; ++i) {
        tr[i].active = 1;
        tr[i].arg_index = i;
        tr[i].cur_reg = arg_regs[i];
    }
    uint64_t visited[8];
    int nvisited = 0;
    uint64_t cur_block_start = cfg->blocks[bi].start;
    uint32_t end_k = k; /* exclusive index of call instruction */
    int hops = 0;
    for (;;) {
        const RBlock *b = &cfg->blocks[bi];
        int active_any = 0;
        for (int i = 0; i < nargs; ++i)
            if (tr[i].active) active_any = 1;
        if (!active_any)
            break;
        /* Scan instructions [0, end_k) backwards in this block. */
        for (uint32_t idx = end_k; idx-- > 0; ) {
            const RInsn *ri = &cfg->insns[b->first_insn + idx];
            const uint8_t *cp = ri->bytes;
            size_t clen = ri->size;
            uint64_t a = ri->va;
            if (!cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn))
                continue;
            const cs_insn *ci = G.cfg_insn;
            if (!ci->detail)
                continue;
            cs_regs regs_r, regs_w;
            uint8_t nr = 0, nw = 0;
            if (cs_regs_access(G.cfg_handle, ci, regs_r, &nr, regs_w, &nw) != CS_ERR_OK) {
                nw = 0;
            }
            for (int ti = 0; ti < nargs; ++ti) {
                if (!tr[ti].active)
                    continue;
                int cr = tr[ti].cur_reg;
                int writes = 0;
                for (uint8_t wi = 0; wi < nw; ++wi) {
                    if (reg_canon_idx(regs_w[wi]) == cr) { writes = 1; break; }
                }
                if (!writes)
                    continue;
                CallerArgVal *v = &vals[ti];
                const cs_x86 *x = &ci->detail->x86;
                int handled = 0;
                if ((ci->id == X86_INS_MOV || ci->id == X86_INS_MOVABS)
                    && x->op_count >= 2 && x->operands[0].type == X86_OP_REG
                    && reg_canon_idx(x->operands[0].reg) == cr) {
                    const cs_x86_op *d = &x->operands[0];
                    const cs_x86_op *src = &x->operands[1];
                    if (d->size == 4 || d->size == 8) {
                        uint8_t width = (uint8_t)(d->size * 8);
                        if (src->type == X86_OP_IMM) {
                            uint64_t val = (uint64_t)src->imm;
                            if (d->size == 4) val &= 0xffffffffull;
                            caller_arg_set_ptr(v, val, width);
                            handled = 1;
                        } else if (src->type == X86_OP_REG) {
                            int sreg = reg_canon_idx(src->reg);
                            if (sreg >= 0 && src->size == d->size) {
                                tr[ti].cur_reg = sreg;
                                handled = 1; /* needs a definition earlier */
                            }
                        } else if (src->type == X86_OP_MEM) {
                            if ((src->mem.base == X86_REG_RBP
                                 || src->mem.base == X86_REG_RSP)
                                && src->mem.index == X86_REG_INVALID) {
                                v->kind = ARGV_STACK;
                                v->stack_off = src->mem.disp;
                                v->width = width;
                                handled = 1;
                            }
                        }
                    }
                } else if (ci->id == X86_INS_LEA && x->op_count >= 2
                           && x->operands[0].type == X86_OP_REG
                           && reg_canon_idx(x->operands[0].reg) == cr
                           && x->operands[1].type == X86_OP_MEM) {
                    const cs_x86_op *d = &x->operands[0];
                    const cs_x86_op *src = &x->operands[1];
                    if (d->size == 4 || d->size == 8) {
                        uint8_t width = (uint8_t)(d->size * 8);
                        if ((src->mem.base == X86_REG_RBP
                             || src->mem.base == X86_REG_RSP)
                            && src->mem.index == X86_REG_INVALID) {
                            v->kind = ARGV_STACK;
                            v->stack_off = src->mem.disp;
                            v->width = width;
                            handled = 1;
                        } else {
                            uint64_t ea = 0;
                            if (src->mem.base == X86_REG_RIP)
                                ea = (uint64_t)(ci->address + ci->size
                                                + (uint64_t)src->mem.disp);
                            else if (src->mem.base == X86_REG_INVALID
                                     && src->mem.index == X86_REG_INVALID)
                                ea = (uint64_t)src->mem.disp;
                            if (ea) {
                                caller_arg_set_ptr(v, ea, width);
                                handled = 1;
                            }
                        }
                    }
                } else if ((ci->id == X86_INS_XOR || ci->id == X86_INS_SUB)
                           && x->op_count >= 2
                           && x->operands[0].type == X86_OP_REG
                           && x->operands[1].type == X86_OP_REG
                           && reg_canon_idx(x->operands[0].reg) == cr
                           && reg_canon_idx(x->operands[1].reg) == cr
                           && x->operands[0].size >= 4) {
                    caller_arg_set_const(v, 0, (uint8_t)(x->operands[0].size * 8));
                    handled = 1;
                }
                if (handled) {
                    if (v->kind != 0)
                        tr[ti].active = 0;
                    continue;
                }
                v->kind = ARGV_UNKNOWN;
                tr[ti].active = 0;
            }
            if (ci->id == X86_INS_CALL || insn_has_group(ci, CS_GRP_CALL)) {
                for (int ti = 0; ti < nargs; ++ti) {
                    if (!tr[ti].active)
                        continue;
                    if (caller_reg_caller_saved(tr[ti].cur_reg)) {
                        vals[ti].kind = ARGV_UNKNOWN;
                        tr[ti].active = 0;
                    }
                }
            }
        }
        active_any = 0;
        for (int i = 0; i < nargs; ++i)
            if (tr[i].active) active_any = 1;
        if (!active_any || hops >= 8)
            break;
        int pred = -1, npred = 0;
        for (size_t pi = 0; pi < cfg->nblocks; ++pi) {
            const RBlock *pb = &cfg->blocks[pi];
            for (uint8_t e = 0; e < pb->succ_count; ++e) {
                if (pb->succ_va[e] == cur_block_start
                    && pb->succ_kind[e] != 3) {
                    npred++;
                    pred = (int)pi;
                    break;
                }
            }
        }
        if (npred != 1 || pred < 0)
            break;
        int seen = 0;
        for (int vi = 0; vi < nvisited; ++vi)
            if (visited[vi] == cfg->blocks[pred].start) { seen = 1; break; }
        if (seen)
            break;
        visited[nvisited++] = cfg->blocks[pred].start;
        bi = (size_t)pred;
        cur_block_start = cfg->blocks[bi].start;
        end_k = cfg->blocks[bi].insn_count;
        hops++;
    }
    for (int i = 0; i < nargs; ++i) {
        if (tr[i].active && vals[i].kind == ARGV_UNKNOWN)
            vals[i].kind = ARGV_UNKNOWN;
    }
}

static void emit_caller_arg_row(Buf *out, uint64_t site, const RexFunc *callerf,
                                int have_caller, int is_import,
                                const RexImportSlot *imp, int is_call,
                                int via_stub, const CallerArgVal *vals,
                                const char *const *reg_names, int nargs)
{
    buf_ch(out, '{');
    int f = 1;
    buf_hex_field(out, "call_site", site, &f);
    uint64_t caddr = have_caller ? callerf->addr : site;
    buf_hex_field(out, "caller", caddr, &f);
    buf_key(out, "caller_name", &f);
    if (have_caller && callerf->name && callerf->name_len)
        buf_json_str(out, callerf->name, callerf->name_len);
    else {
        char synthetic[32];
        snprintf(synthetic, sizeof synthetic, "sub_%llx", (unsigned long long)caddr);
        buf_json_cstr(out, synthetic, strlen(synthetic));
    }
    buf_bool_field(out, "caller_symbol",
                   have_caller && callerf->name && callerf->name_len, &f);
    buf_key(out, "kind", &f);
    if (is_import && imp) {
        const char *kn = is_call ? "import_call" : "tail_import_call";
        buf_json_cstr(out, kn, strlen(kn));
    } else {
        buf_json_cstr(out, is_call ? "call" : "tail_call", is_call ? 4 : 9);
    }
    if (is_import && imp) {
        buf_bool_field(out, "import", 1, &f);
        buf_key(out, "via", &f);
        buf_json_cstr(out, via_stub ? "stub" : "slot", 4);
        if (imp->name && imp->name_len)
            buf_str_field(out, "name", imp->name, imp->name_len, &f);
        if (imp->library && imp->library_len)
            buf_str_field(out, "library", imp->library, imp->library_len, &f);
        if (imp->has_va)
            buf_hex_field(out, "slot", imp->va, &f);
        if (imp->has_stub)
            buf_hex_field(out, "stub", imp->stub, &f);
    }
    int partial = 0;
    buf_key(out, "args", &f);
    buf_ch(out, '[');
    for (int i = 0; i < nargs; ++i) {
        if (i) buf_ch(out, ',');
        const CallerArgVal *v = &vals[i];
        buf_ch(out, '{');
        int af = 1;
        buf_dec_field(out, "index", (uint64_t)i, &af);
        buf_key(out, "register", &af);
        buf_json_cstr(out, reg_names[i], strlen(reg_names[i]));
        const char *kind = v->kind == ARGV_CONST ? "constant"
            : v->kind == ARGV_STRING ? "string"
            : v->kind == ARGV_STACK ? "stack" : "unknown";
        buf_key(out, "kind", &af);
        buf_json_cstr(out, kind, strlen(kind));
        if (v->kind == ARGV_CONST) {
            buf_dec_field(out, "value", v->value, &af);
            buf_hex_field(out, "value_hex", v->value, &af);
            if (v->width)
                buf_dec_field(out, "width", v->width, &af);
        } else if (v->kind == ARGV_STRING) {
            buf_key(out, "value", &af);
            buf_json_str(out, (const uint8_t *)v->text, v->text_len);
            buf_hex_field(out, "value_hex", v->value, &af);
            buf_key(out, "string", &af);
            buf_json_str(out, (const uint8_t *)v->text, v->text_len);
            if (v->encoding) {
                buf_key(out, "encoding", &af);
                buf_json_cstr(out, v->encoding, strlen(v->encoding));
            }
            if (v->width)
                buf_dec_field(out, "width", v->width, &af);
        } else if (v->kind == ARGV_STACK) {
            buf_i64_field(out, "stack_offset", v->stack_off, &af);
            if (v->width)
                buf_dec_field(out, "width", v->width, &af);
        } else {
            partial = 1;
        }
        const char *conf = v->kind == ARGV_CONST ? "exact"
            : v->kind == ARGV_UNKNOWN ? "unknown" : "heuristic";
        buf_key(out, "confidence", &af);
        buf_json_cstr(out, conf, strlen(conf));
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_bool_field(out, "partial", partial, &f);
    buf_key(out, "confidence", &f);
    buf_json_cstr(out, partial ? "partial" : "exact", partial ? 7 : 5);
    buf_ch(out, '}');
}

__attribute__((noinline)) static int emit_caller_args_query(Buf *out, uint64_t va, uint64_t cursor,
                                  uint64_t limit, const uint8_t *name,
                                  size_t name_len)
{
    if (limit == 0) limit = 32;
    if (limit > 128) limit = 128;
    RexFunc targetf;
    memset(&targetf, 0, sizeof targetf);
    const RexImportSlot *imp = NULL;
    int is_import = 0;
    if (!va && name_len > 0) {
        if (!resolve_named_target(name, name_len, &va, &imp, &targetf, &is_import))
            return AN_ERR_NOT_FOUND;
    } else if (va) {
        imp = import_find_slot(va);
        if (!imp)
            imp = import_find_stub(va);
        if (imp) {
            is_import = 1;
            if (imp->has_va) va = imp->va;
            else if (imp->has_stub) va = imp->stub;
        }
    }
    uint64_t tstart = 0, tend = 0;
    if (is_import && imp)
        tstart = imp->has_va ? imp->va : imp->stub;
    else {
        if (!fast_resolve_func(va, &targetf, 1))
            return AN_ERR_NOT_FOUND;
        tstart = targetf.addr;
        tend = targetf.end;
    }
    int is_x86_64 = G.arch == REX_ARCH_X86_64;
    int ms_abi = is_x86_64 && G.image_format == IMAGE_FMT_PE;
    static const char *const sysv_names[6] = {"rdi", "rsi", "rdx", "rcx", "r8", "r9"};
    static const char *const ms_names[4] = {"rcx", "rdx", "r8", "r9"};
    const char *const *reg_names = ms_abi ? ms_names : sysv_names;
    int nargs = ms_abi ? 4 : 6;
    int arg_regs[6] = {0};
    if (is_x86_64) {
        if (ms_abi) {
            arg_regs[0] = 2; arg_regs[1] = 3; arg_regs[2] = 8; arg_regs[3] = 9;
        } else {
            arg_regs[0] = 5; arg_regs[1] = 4; arg_regs[2] = 3;
            arg_regs[3] = 2; arg_regs[4] = 8; arg_regs[5] = 9;
        }
    } else {
        nargs = 0;
    }
    if (!is_x86_64) {
        nargs = 0;
        reg_names = sysv_names;
    }
    load_sections();
    load_phdrs();
    if (!cfg_ensure_handle())
        return AN_ERR_OOM;

    buf_ch(out, '{');
    int first = 1;
    buf_dec_field(out, "schema_version", 1, &first);
    buf_hex_field(out, "target", tstart, &first);
    if (tend > tstart) {
        buf_hex_field(out, "end", tend, &first);
        buf_hex_field(out, "size", tend - tstart, &first);
    }
    buf_key(out, "target_kind", &first);
    buf_json_cstr(out, is_import ? "import" : "function",
                  is_import ? 6 : 8);
    buf_key(out, "abi", &first);
    buf_json_cstr(out, is_x86_64 ? (ms_abi ? "ms_x64" : "sysv_x64") : "unsupported",
                  is_x86_64 ? (ms_abi ? 6 : 8) : 11);
    buf_key(out, "name", &first);
    if (is_import && imp) {
        if (imp->name && imp->name_len)
            buf_json_str(out, imp->name, imp->name_len);
        else
            buf_lit(out, "\"\"");
        if (imp->library && imp->library_len)
            buf_str_field(out, "library", imp->library, imp->library_len, &first);
        if (imp->has_va)
            buf_hex_field(out, "slot", imp->va, &first);
        if (imp->has_stub)
            buf_hex_field(out, "stub", imp->stub, &first);
        if (imp->has_ordinal)
            buf_dec_field(out, "ordinal", imp->ordinal, &first);
        if (imp->has_hint)
            buf_dec_field(out, "hint", imp->hint, &first);
    } else {
        emit_func_name(out, &targetf);
        if (targetf.name && targetf.name_len)
            buf_bool_field(out, "symbol", 1, &first);
    }
    buf_key(out, "items", &first);
    buf_ch(out, '[');

    uint64_t budget = 16ull * 1024 * 1024;
    uint64_t scanned = 0;
    uint64_t emitted = 0;
    uint64_t last_site = 0;
    int has_more = 0;
    int scan_limited = 0;
    uint64_t imp_va = (is_import && imp) ? (imp->has_va ? imp->va : 0) : 0;
    uint64_t imp_stub = (is_import && imp && imp->has_stub) ? imp->stub : 0;
    CallerCfgCache cache;
    memset(&cache, 0, sizeof cache);
    if (G.sec_valid && G.secs) {
        for (size_t si = 0; si < G.shnum && !has_more; ++si) {
            const RexSec *sec = &G.secs[si];
            if (!(sec->flags & 4) || !(sec->flags & 2))
                continue;
            if (sec->type == 8 || sec->size < 1 || sec->off > G.size
                || sec->size > G.size - sec->off)
                continue;
            if (scanned >= budget) { scan_limited = 1; break; }
            uint64_t avail = sec->size;
            if (avail > budget - scanned) avail = budget - scanned;
            const uint8_t *ptr = G.map + sec->off;
            size_t left = (size_t)avail;
            uint64_t addr = sec->addr;
            while (left > 0) {
                uint64_t site = addr;
                uint64_t before_left = left;
                if (!cs_disasm_iter(G.cfg_handle, &ptr, &left, &addr, G.cfg_insn)) {
                    if (left <= 1) { left = 0; break; }
                    ptr++;
                    left--;
                    addr++;
                    if (scanned + 1 > budget) { scan_limited = 1; break; }
                    scanned++;
                    continue;
                }
                scanned += before_left - left;
                const cs_insn *ci = G.cfg_insn;
                int is_call = arch_insn_is_call(ci);
                int is_jump = arch_insn_is_jump(ci) && arch_insn_is_uncond_jmp(ci);
                if (!ci->detail || (!is_call && !is_jump))
                    continue;
                if (is_import && site_in_plt_range(site))
                    continue;
                int matched = 0, via_stub = 0;
                if (is_import && imp) {
                    uint64_t tgt = 0;
                    if (arch_insn_imm_target(ci, &tgt)
                        && imp_stub && (tgt == imp_stub
                                        || (tgt & ~1ull) == imp_stub)) {
                        matched = 1;
                        via_stub = 1;
                    }
                    if (!matched && imp_va) {
                        uint64_t memt = 0;
                        if (insn_mem_ref_target(ci, &memt) && memt == imp_va)
                            matched = 1;
                    }
                } else {
                    uint64_t tgt = 0;
                    if (arch_insn_imm_target(ci, &tgt)
                        && (tgt == tstart || (tgt & ~1ull) == tstart))
                        matched = 1;
                }
                if (!matched || site <= cursor)
                    continue;
                if (emitted >= limit) {
                    has_more = 1;
                    break;
                }
                RexFunc callerf;
                int have_caller = fast_resolve_func(site, &callerf, 1);
                CallerArgVal vals[6];
                memset(vals, 0, sizeof vals);
                if (nargs > 0)
                    caller_args_recover(&cache, site, arg_regs, nargs, vals);
                if (emitted) buf_ch(out, ',');
                emit_caller_arg_row(out, site, &callerf, have_caller,
                                    is_import, imp, is_call, via_stub,
                                    vals, reg_names, nargs);
                last_site = site;
                emitted++;
            }
            if (scanned >= budget && left > 0) scan_limited = 1;
        }
    }
    caller_cfg_cache_reset(&cache);
    buf_ch(out, ']');
    buf_dec_field(out, "count", emitted, &first);
    if (has_more) {
        buf_key(out, "next_cursor", &first);
        buf_hex_str(out, last_site);
    }
    buf_key(out, "stop_reason", &first);
    if (has_more)
        buf_json_cstr(out, "page_limit", 10);
    else if (scan_limited)
        buf_json_cstr(out, "scan_limit", 10);
    else
        buf_json_cstr(out, "end", 3);
    buf_ch(out, '}');
    return AN_OK;
}
