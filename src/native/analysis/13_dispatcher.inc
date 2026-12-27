static void emit_analyze_json(Buf *out, const AnalyzeStats *stp)
{
    const AnalyzeStats *st = stp;
    uint64_t discovered = G.nfuncs > G.base_func_count
        ? (uint64_t)(G.nfuncs - G.base_func_count) : 0;
    buf_ch(out, '{');
    int first = 1;
    buf_dec_field(out, "schema_version", 1, &first);
    buf_hex_field(out, "entry", G.e_entry, &first);
    buf_bool_field(out, "symbols", G.nfuncs > 0, &first);
    buf_dec_field(out, "functions", G.nfuncs, &first);
    uint64_t from_symbol = 0, from_eh = 0, from_other = 0;
    uint64_t from_call = 0, from_gap = 0, from_reloc = 0, from_data = 0;
    uint64_t from_vtable = 0, from_go = 0, func_bytes = 0;
    for (size_t i = 0; i < G.nfuncs; ++i) {
        const RexFunc *f = &G.funcs[i];
        if (f->source & FUNC_SRC_SYMBOL) from_symbol++;
        if (f->source & FUNC_SRC_EH_FRAME) from_eh++;
        if (f->source & (FUNC_SRC_ENTRY | FUNC_SRC_INIT_ARRAY | FUNC_SRC_PLT))
            from_other++;
        if (f->source & FUNC_SRC_CALL) from_call++;
        if (f->source & FUNC_SRC_GAP) from_gap++;
        if (f->source & FUNC_SRC_RELOC) from_reloc++;
        if (f->source & FUNC_SRC_DATA) from_data++;
        if (f->source & FUNC_SRC_VTABLE) from_vtable++;
        if (f->source & FUNC_SRC_GO) from_go++;
        if (f->end > f->addr)
            func_bytes += f->end - f->addr;
    }
    buf_dec_field(out, "symbol_functions", from_symbol, &first);
    buf_dec_field(out, "eh_frame_functions", from_eh, &first);
    buf_dec_field(out, "seed_functions", from_other, &first);
    buf_dec_field(out, "call_functions", from_call, &first);
    buf_dec_field(out, "gap_functions", from_gap, &first);
    buf_dec_field(out, "reloc_functions", from_reloc, &first);
    buf_dec_field(out, "data_functions", from_data, &first);
    buf_dec_field(out, "vtable_functions", from_vtable, &first);
    buf_dec_field(out, "gopclntab_functions", from_go, &first);
    buf_hex_field(out, "function_bytes", func_bytes, &first);
    buf_dec_field(out, "reloc_targets", G.disc_reloc_targets, &first);
    buf_dec_field(out, "data_targets", G.disc_data_targets, &first);
    buf_dec_field(out, "vtable_targets", G.disc_vtable_targets, &first);
    buf_dec_field(out, "gopclntab_seeds", G.disc_go_functions, &first);
    buf_dec_field(out, "gap_seeds", G.disc_gap_functions, &first);
    buf_dec_field(out, "tail_targets", G.disc_tail_targets, &first);
    buf_dec_field(out, "evidence_candidates", G.disc_evidence_candidates, &first);
    buf_hex_field(out, "data_bytes_scanned", G.disc_data_bytes, &first);
    buf_bool_field(out, "data_scan_limited", G.disc_data_limited, &first);
    buf_dec_field(out, "exec_sections", st->exec_sections, &first);
    buf_hex_field(out, "exec_bytes", st->exec_bytes, &first);
    buf_hex_field(out, "scanned_bytes", st->scanned_bytes, &first);
    buf_hex_field(out, "decoded_bytes", st->decoded_bytes, &first);
    buf_dec_field(out, "instructions", st->instructions, &first);
    buf_dec_field(out, "direct_calls", st->direct_calls, &first);
    buf_dec_field(out, "indirect_calls", st->indirect_calls, &first);
    buf_dec_field(out, "call_targets", st->call_targets, &first);
    buf_dec_field(out, "immediate_targets", st->immediate_targets, &first);
    buf_dec_field(out, "discovered_functions", discovered, &first);
    buf_bool_field(out, "scan_limited", st->scan_limited, &first);
    buf_bool_field(out, "discovery_limited", st->discovery_limited, &first);
    buf_bool_field(out, "decoder_error", st->decoder_error, &first);
    buf_bool_field(out, "timed_out", g_timed_out, &first);
    if (g_timeout_ms) buf_dec_field(out, "timeout_ms", g_timeout_ms, &first);
    buf_key(out, "stop_reason", &first);
    const char *reason = g_timed_out ? "timeout" : st->scan_limited ? "scan_limit" :
                         st->decoder_error ? "decoder_error" : "complete";
    buf_json_cstr(out, reason, strlen(reason));
    buf_ch(out, '}');
}

static int emit_analyze_query(Buf *out)
{
    AnalyzeStats cached;
    if (func_cache_try_load(&cached)) {
        emit_analyze_json(out, &cached);
        return AN_OK;
    }
    ensure_funcs_loaded();
    if (!G.base_func_count_set) {
        G.base_func_count = G.nfuncs;
        G.base_func_count_set = 1;
    }
    AnalyzeStats st;
    memset(&st, 0, sizeof st);
    discover_call_functions_linear(NULL, NULL, NULL, 0, &st);
    st.immediate_targets = 0;
    discover_functions_recursive(&G.funcs, &G.nfuncs, &G.capfuncs, &st, NULL, 0);
    if (G.funcs && G.nfuncs)
        merge_functions(G.funcs, G.nfuncs);
    if (!g_timed_out) expand_gap_functions(&st);
    G.funcs_expanded = !g_timed_out;
    if (!g_timed_out) func_cache_save(&st);
    emit_analyze_json(out, &st);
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
    if (op_len == 8 && memcmp(op, "demangle", 8) == 0) {
        buf_reset(&g_out);
        Buf dm = {0};
        int ok = demangle_symbol(name, name_len, &dm);
        buf_lit(&g_out, "{\"schema_version\":1,\"input\":");
        buf_json_str(&g_out, name ? name : (const uint8_t *)"", name_len);
        buf_lit(&g_out, ",\"output\":");
        if (ok && dm.len)
            buf_json_str(&g_out, dm.data, dm.len);
        else
            buf_json_str(&g_out, name ? name : (const uint8_t *)"", name_len);
        buf_lit(&g_out, ",\"demangled\":");
        buf_lit(&g_out, ok && dm.len ? "true" : "false");
        buf_ch(&g_out, '}');
        free(dm.data);
        int32_t dres = 0;
        int drc = finish_output(out, out_cap, &dres);
        return drc == AN_OK ? dres : drc;
    }
    if (op_len == 7 && memcmp(op, "cachegc", 7) == 0) {
        buf_reset(&g_out);
        int rc = emit_cache_gc_query(&g_out, path, path_len, a);
        if (rc != AN_OK) return rc;
        int32_t result = 0;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 5 && memcmp(op, "debug", 5) == 0) {
        buf_reset(&g_out);
        int rc = emit_debug_query(&g_out, path, path_len, a, b, c, name, name_len);
        if (rc != AN_OK) return rc;
        int32_t result = 0;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 7 && memcmp(op, "foreign", 7) == 0) {
        buf_reset(&g_out);
        int rc = emit_foreign_query(&g_out, path, path_len, a);
        if (rc != AN_OK) return rc;
        int32_t result = 0;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    int raw_ok = (op_len == 8 && memcmp(op, "wstrings", 8) == 0)
        || (op_len == 2 && memcmp(op, "ar", 2) == 0)
        || (op_len == 6 && memcmp(op, "search", 6) == 0 && (a == 0 || a == 2));
    int rc = raw_ok ? analysis_open_mode(path, path_len, 0)
                    : analysis_open(path, path_len);
    if (rc != AN_OK)
        return rc;
    buf_reset(&g_out);
    int32_t result = 0;
    if (op_len == 3 && memcmp(op, "sig", 3) == 0) {
        rc = emit_sig_query(&g_out, a, b, name, name_len);
        if (rc != AN_OK)
            return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 7 && memcmp(op, "analyze", 7) == 0) {
        uint64_t timeout_ms = a;
        if (!timeout_ms) {
            const char *envt = getenv("REX_TIMEOUT_MS");
            if (envt && *envt) timeout_ms = strtoull(envt, NULL, 10);
        }
        analysis_set_timeout(timeout_ms);
        analysis_set_threads(b);
        rc = emit_analyze_query(&g_out);
        if (rc != AN_OK)
            return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 7 && memcmp(op, "vtables", 7) == 0) {
        rc = emit_vtables_query(&g_out, b ? b : 64);
        if (rc != AN_OK)
            return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 3 && memcmp(op, "btf", 3) == 0) {
        rc = emit_btf_query(&g_out, a, b ? b : 64, name, name_len);
        if (rc != AN_OK) return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 3 && memcmp(op, "ctf", 3) == 0) {
        rc = emit_ctf_query(&g_out);
        if (rc != AN_OK) return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 2 && memcmp(op, "go", 2) == 0) {
        rc = emit_go_pcln_query(&g_out, a, b ? b : 64, name, name_len);
        if (rc != AN_OK) return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 4 && memcmp(op, "core", 4) == 0) {
        rc = emit_core_query(&g_out);
        if (rc != AN_OK) return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 9 && memcmp(op, "debuginfo", 9) == 0) {
        rc = emit_debuginfo_query(&g_out);
        if (rc != AN_OK) return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 4 && memcmp(op, "diff", 4) == 0) {
        rc = emit_diff_query(&g_out, name, name_len, a, b ? b : 64);
        if (rc != AN_OK) return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 13 && memcmp(op, "patch-preview", 13) == 0) {
        rc = emit_patch_preview(&g_out, a, name, name_len);
        if (rc != AN_OK) return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 11 && memcmp(op, "patch-apply", 11) == 0) {
        rc = emit_patch_apply(&g_out, a, name, name_len);
        if (rc != AN_OK) return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 8 && memcmp(op, "annotate", 8) == 0) {
        rc = emit_annotate_query(&g_out, 0, 64, a, b, name, name_len);
        if (rc != AN_OK) return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 11 && memcmp(op, "annotations", 11) == 0) {
        rc = emit_annotations_list(&g_out, a, b ? b : 64);
        if (rc != AN_OK) return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 10 && memcmp(op, "unannotate", 10) == 0) {
        rc = emit_unannotate_query(&g_out, a, b);
        if (rc != AN_OK) return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 3 && memcmp(op, "emu", 3) == 0) {
        rc = emit_emu_query(&g_out, a, b, name, name_len);
        if (rc != AN_OK) return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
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
        rc = emit_funcs_query(&g_out, a, b ? b : 64, name, name_len, c != 0);
        if (rc != AN_OK)
            return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 4 && memcmp(op, "func", 4) == 0) {
        rc = emit_func_query(&g_out, a, c != 0, 0, 0);
        if (rc != AN_OK)
            return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 3 && memcmp(op, "cfg", 3) == 0) {
        rc = emit_func_query(&g_out, a, 1, b, c ? c : 128);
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
    if (op_len == 7 && memcmp(op, "callers", 7) == 0) {
        rc = emit_callers_query(&g_out, a, b, c ? c : 64);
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
    if (op_len == 4 && memcmp(op, "deps", 4) == 0) {
        rc = emit_deps_query(&g_out, a ? a : 64);
        if (rc != AN_OK)
            return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 7 && memcmp(op, "resolve", 7) == 0) {
        rc = emit_resolve_query(&g_out, a, b ? b : 64, name, name_len);
        if (rc != AN_OK)
            return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 7 && memcmp(op, "similar", 7) == 0) {
        rc = emit_similar_query(&g_out, a, b ? b : 16, c, name, name_len);
        if (rc != AN_OK)
            return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 4 && memcmp(op, "bsim", 4) == 0) {
        rc = emit_bsim_build_query(&g_out, a ? a : 4096, name, name_len);
        if (rc != AN_OK)
            return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if ((op_len == 2 && memcmp(op, "ir", 2) == 0)
        || (op_len == 8 && memcmp(op, "dataflow", 8) == 0)) {
        rc = emit_ir_query(&g_out, a, b ? b : 512);
        if (rc != AN_OK)
            return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 5 && memcmp(op, "index", 5) == 0) {
        rc = emit_index_query(&g_out, a != 0);
        if (rc != AN_OK)
            return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 5 && memcmp(op, "graph", 5) == 0) {
        rc = emit_graph_query(&g_out, a, b, c ? c : 64, name, name_len);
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
    if (op_len == 2 && memcmp(op, "ar", 2) == 0) {
        rc = emit_ar_query(&g_out, a, b ? b : 64);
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
        rc = emit_decompile_query(&g_out, a, b, c);
        if (rc != AN_OK)
            return rc;
        rc = finish_output(out, out_cap, &result);
        return rc == AN_OK ? result : rc;
    }
    if (op_len == 13 && memcmp(op, "decompile-all", 13) == 0) {
        rc = emit_decompile_all_query(&g_out, a, b, c);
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
    if (op_len == 6 && memcmp(op, "inline", 6) == 0) {
        rc = emit_inline_query(&g_out, a);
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
