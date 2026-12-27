/* Function table                                                            */

static int analysis_resolve_data_pointer(uint64_t va, uint64_t *out);
static int analysis_vtable_slot_of(uint64_t slot_va, uint64_t *vtable_out,
                                   uint32_t *slot_out);
static int plausible_func_start(uint64_t va);
static int analyze_is_code_va_slow(uint64_t va);
static inline int analyze_is_code_va(uint64_t va);
static int va_in_plt_section(uint64_t va);
static int symbol_name_for_va(uint64_t va, const uint8_t **name, size_t *len,
                              uint8_t *binding_out, uint8_t *type_out);

/* Bounded open-addressed VA set used to deduplicate discovery evidence. */
typedef struct {
    uint64_t *keys;
    size_t cap;
    size_t count;
    int has_zero;
} FuncAddrSet;

static int func_addr_set_add(FuncAddrSet *set, uint64_t va)
{
    if (!va) {
        if (set->has_zero)
            return 0;
        set->has_zero = 1;
        return 1;
    }
    if (set->cap == 0) {
        set->keys = calloc(2048, sizeof *set->keys);
        if (!set->keys) return 0;
        set->cap = 2048;
    }
    if ((set->count + 1) * 2 >= set->cap) {
        size_t nc = set->cap * 2;
        uint64_t *nk = calloc(nc, sizeof *nk);
        if (!nk) return 0;
        for (size_t i = 0; i < set->cap; ++i) {
            if (!set->keys[i]) continue;
            uint64_t v = set->keys[i];
            size_t pos = (size_t)((v * 11400714819323198485ull) >> 48) & (nc - 1);
            while (nk[pos]) pos = (pos + 1) & (nc - 1);
            nk[pos] = v;
        }
        free(set->keys);
        set->keys = nk;
        set->cap = nc;
    }
    size_t pos = (size_t)((va * 11400714819323198485ull) >> 48) & (set->cap - 1);
    while (set->keys[pos]) {
        if (set->keys[pos] == va) return 0;
        pos = (pos + 1) & (set->cap - 1);
    }
    set->keys[pos] = va;
    set->count++;
    return 1;
}

static void func_addr_set_free(FuncAddrSet *set)
{
    free(set->keys);
    memset(set, 0, sizeof *set);
}

static uint64_t symbol_value_va(uint16_t shndx, uint64_t raw)
{
    if (G.e_type == 1) {
        load_sections();
        if (!G.sec_valid || !G.secs || shndx == 0 || shndx >= G.shnum)
            return 0;
        const RexSec *sc = &G.secs[shndx];
        if (!(sc->flags & 2))
            return 0;
        if (raw > UINT64_MAX - sc->addr)
            return 0;
        return sc->addr + raw;
    }
    return raw;
}

static int is_exec_va(uint64_t va)
{
    if (!G.ph_loaded)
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
    if ((!start && G.image_format != IMAGE_FMT_MACHO) || !is_exec_va(start))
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
        uint32_t syment = elf_sym_entsize();
        if (ss->entsize != syment || ss->off > G.size || ss->size > G.size - ss->off)
            continue;
        const RexSec *strsec = section_by_index(ss->link);
        if (!strsec || strsec->type != 3 || strsec->off > G.size
            || strsec->size > G.size - strsec->off)
            continue;
        uint64_t count = ss->size / syment;
        const uint8_t *strtab = G.map + strsec->off;
        for (uint64_t i = 0; i < count; ++i) {
            RexSym sym;
            if (!symbol_at(G.map + ss->off, count, i, &sym))
                break;
            uint8_t ty = sym.info & 15;
            if (ty != 2 && ty != 10)
                continue;
            if (sym.shndx == 0 || (sym.value == 0 && G.e_type != 1))
                continue;
            uint64_t eff = symbol_value_va(sym.shndx, sym.value);
            if (G.arch == REX_ARCH_ARM) {
                /* Thumb function symbols carry the mode in bit 0. */
                eff &= ~1ull;
                if (!eff || (eff & 1))
                    continue;
            } else if (!eff && G.e_type != 1) {
                continue;
            }
            const uint8_t *nm = NULL;
            size_t nl = 0;
            str_at(strtab, (size_t)strsec->size, sym.name_off, &nm, &nl);
            if (nl == 0)
                continue;
            uint64_t end = sym.size > 0 && sym.size < UINT64_MAX - eff
                         ? eff + sym.size : 0;
            func_add(arr, n, cap, eff, end, nm, nl, FUNC_SRC_SYMBOL,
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
        if (!analysis_resolve_data_pointer(va + off, &ptr) || !ptr)
            continue;
        if (ptr && ptr != UINT64_MAX)
            func_add(arr, n, cap, ptr, 0, NULL, 0, source, 0, 0);
    }
}

/* Decode a small bounded window and require a terminal instruction.  This is
   used only to validate strong data/relocation evidence for leaf functions
   that use neither frame pointers nor endbr64. */
static int discover_decode_terminal(uint64_t va, int max_insns)
{
    if (!va || !analyze_is_code_va_slow(va))
        return 0;
    uint64_t off = 0, avail = 0;
    if (!va_to_file(va, &off, &avail) || avail == 0 || !cfg_ensure_handle())
        return 0;
    const uint8_t *ptr = G.map + off;
    size_t left = avail < 64 ? (size_t)avail : 64;
    uint64_t cur = va;
    for (int i = 0; i < max_insns && left > 0; ++i) {
        if (!cs_disasm_iter(G.cfg_handle, &ptr, &left, &cur, G.cfg_insn))
            return 0;
        const cs_insn *ci = G.cfg_insn;
        if (ci->id == X86_INS_RET || ci->id == X86_INS_RETF
            || ci->id == X86_INS_IRET || ci->id == X86_INS_IRETQ
            || ci->id == X86_INS_JMP || insn_has_group(ci, CS_GRP_RET))
            return 1;
        if (ci->id == X86_INS_UD2 || ci->id == X86_INS_HLT
            || ci->id == X86_INS_INT3)
            return 1;
        if (ci->id == X86_INS_CALL || insn_has_group(ci, CS_GRP_JUMP))
            continue;
    }
    return 0;
}

static int discover_validate_code_start(uint64_t va)
{
    if (!va || !analyze_is_code_va(va))
        return 0;
    if (plausible_func_start(va))
        return 1;
    uint64_t es = 0, ee = 0;
    if (eh_lookup(va, &es, &ee) && es == va)
        return 1;
    if (va_in_plt_section(va))
        return 1;
    const uint8_t *nm = NULL;
    size_t nl = 0;
    if (symbol_name_for_va(va, &nm, &nl, NULL, NULL))
        return 1;
    return discover_decode_terminal(va, 12);
}

/* ARM EHABI index table: each 8-byte entry is encoded relative to its own
   address (PREL31) and identifies a function start even without symbols. */
static void collect_arm_exidx_functions(RexFunc **arr, size_t *n, size_t *cap,
                                        FuncAddrSet *seen)
{
    if (G.arch != REX_ARCH_ARM)
        return;
    load_sections();
    if (!G.sec_valid || !G.secs)
        return;
    for (size_t si = 0; si < G.shnum; ++si) {
        const RexSec *sec = &G.secs[si];
        int is_exidx = sec->type == 0x70000001u
            || (sec->name_len == 10 && memcmp(sec->name, ".ARM.exidx", 10) == 0);
        if (!is_exidx || sec->size < 8 || sec->off > G.size
            || sec->size > G.size - sec->off)
            continue;
        uint64_t count = sec->size / 8;
        if (count > 65536) count = 65536;
        for (uint64_t i = 0; i < count; ++i) {
            const uint8_t *p = G.map + sec->off + i * 8;
            uint32_t w = rex_rd32(p);
            int32_t off = (int32_t)(w << 1) >> 1;
            uint64_t entry_va = sec->addr + i * 8;
            uint64_t fn = (entry_va + (int64_t)off) & ~1ull;
            if (!analyze_is_code_va(fn))
                continue;
            if (!func_addr_set_add(seen, fn))
                continue;
            func_add(arr, n, cap, fn, 0, NULL, 0, FUNC_SRC_EH_FRAME, 0, 0);
        }
    }
}

static void collect_go_pclntab_functions(RexFunc **arr, size_t *n, size_t *cap,
                                         FuncAddrSet *seen)
{
    load_sections();
    if (!G.sec_valid || !G.secs || G.e_type == 1)
        return;
    const RexSec *sec = find_section_name(".gopclntab");
    if (!sec || !sec->size || sec->off > G.size || sec->size > G.size - sec->off)
        return;
    uint64_t sz = sec->size;
    if (sz < 72 || sz > (128ull << 20))
        return;
    const uint8_t *p = G.map + sec->off;
    uint32_t magic = rex_rd32(p);
    if (magic != 0xfffffff1u && magic != 0xfffffff0u)
        return;
    if (p[7] != 8) /* 64-bit Go pclntab */
        return;
    uint64_t nfunc = rex_rd64(p + 8);
    uint64_t text_start = rex_rd64(p + 24);
    uint64_t funcname_off = rex_rd64(p + 32);
    uint64_t pcln_off = rex_rd64(p + 64);
    const RexSec *text = find_section_name(".text");
    uint64_t text_va = text ? text->addr : 0;
    if (!text_start || !analyze_is_code_va(text_start))
        text_start = text_va;
    if (!text_start || !text)
        return;
    if (nfunc == 0 || nfunc > 2000000)
        return;
    if (funcname_off >= sz || pcln_off >= sz)
        return;
    if (nfunc > (sz - pcln_off) / 8)
        nfunc = (sz - pcln_off) / 8;
    uint64_t capn = 200000;
    if (nfunc > capn)
        nfunc = capn;
    for (uint64_t i = 0; i < nfunc; ++i) {
        uint64_t ft = pcln_off + i * 8;
        uint32_t entryoff = rex_rd32(p + ft);
        uint32_t funcoff = rex_rd32(p + ft + 4);
        uint64_t fo = pcln_off + funcoff;
        if (fo + 8 > sz)
            continue;
        int32_t nameoff = (int32_t)rex_rd32(p + fo + 4);
        if (nameoff < 0 || funcname_off + (uint64_t)nameoff >= sz)
            continue;
        uint64_t noff = funcname_off + (uint64_t)nameoff;
        const uint8_t *nm = p + noff;
        size_t nl = 0;
        while (noff + nl < sz && nm[nl] && nl < 512)
            nl++;
        if (nl == 0)
            continue;
        uint64_t entry = text_start + entryoff;
        if (!analyze_is_code_va(entry))
            continue;
        uint64_t foff = 0, favail = 0;
        if (va_to_file(entry, &foff, &favail) && favail) {
            uint8_t b = G.map[foff];
            if (b == 0xcc || b == 0x00)
                continue; /* Go linker marker/padding pseudo entries */
        }
        if (!func_addr_set_add(seen, entry))
            continue;
        func_add(arr, n, cap, entry, 0, nm, nl, FUNC_SRC_GO, 0, 0);
        G.disc_go_functions++;
        G.disc_evidence_candidates++;
        if (seen->count >= 100000)
            break;
    }
}

static void collect_reloc_function_seeds(RexFunc **arr, size_t *n, size_t *cap,
                                         FuncAddrSet *seen)
{
    load_sections();
    if (!G.sec_valid || !G.secs)
        return;
    uint64_t scanned = 0;
    const uint64_t max_entries = 1ull << 20;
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
        uint64_t nsyms = 0;
        symtab_for_reloc((RexSec *)rs, &symsec, NULL, NULL, &nsyms);
        uint64_t cnt = rs->size / esz;
        if (cnt > max_entries - scanned) {
            cnt = max_entries - scanned;
            G.disc_data_limited = 1;
        }
        scanned += cnt;
        const RexSec *target_sec = rs->info && rs->info < G.shnum
                                 ? &G.secs[rs->info] : NULL;
        for (uint64_t j = 0; j < cnt; ++j) {
            const uint8_t *p = G.map + rs->off + j * esz;
            uint64_t raw_loc = rex_rd64(p);
            uint64_t info = rex_rd64(p + 8);
            uint32_t rtype = (uint32_t)(info & 0xffffffffu);
            uint32_t symidx = (uint32_t)(info >> 32);
            int64_t addend = rela ? (int64_t)rex_rd64(p + 16) : 0;
            uint64_t loc = raw_loc;
            if (G.e_type == 1 && target_sec)
                loc = target_sec->addr + raw_loc;
            /* Relocations inside executable code are call/branch fixups;
               function symbols and direct call targets cover those already. */
            if (target_sec && (target_sec->flags & 4))
                continue;
            if (G.e_type != 1 && analyze_is_code_va(loc))
                continue;
            if (!rela && loc) {
                uint64_t foff = 0, favail = 0;
                if (va_to_file(loc, &foff, &favail) && favail >= 8)
                    addend = (int64_t)rex_rd64(G.map + foff);
            }
            uint64_t target = 0;
            int is_func_sym = 0;
            if (rtype == 8 || rtype == 37) {
                target = (uint64_t)addend;
            } else if (symsec && symidx && symidx < nsyms) {
                RexSym sym;
                if (!symbol_at(G.map + symsec->off, nsyms, symidx, &sym))
                    continue;
                uint8_t ty = sym.info & 15;
                is_func_sym = ty == 2 || ty == 10;
                uint64_t eff = symbol_value_va(sym.shndx, sym.value);
                if (!eff)
                    continue;
                if (rtype == 2 || rtype == 4 || rtype == 41 || rtype == 42
                    || G.e_type == 1)
                    target = eff;
                else
                    target = eff + (uint64_t)addend;
            }
            if (!target || target == UINT64_MAX || !analyze_is_code_va(target))
                continue;
            if (!is_func_sym && !discover_validate_code_start(target))
                continue;
            if (!func_addr_set_add(seen, target))
                continue;
            func_add(arr, n, cap, target, 0, NULL, 0, FUNC_SRC_RELOC, 0, 0);
            G.disc_reloc_targets++;
            G.disc_evidence_candidates++;
            if (seen->count >= 100000)
                break;
        }
        if (scanned >= max_entries || seen->count >= 100000)
            break;
    }
}

static int discovery_skip_data_section(const RexSec *s)
{
    if (!s->name || !s->name_len)
        return 0;
    static const char *const skip[] = {
        ".gopclntab", ".go.type", ".go.func", ".go.buildinfo",
        ".eh_frame", ".eh_frame_hdr", ".gcc_except_table",
        ".dynamic", ".dynstr", ".dynsym", ".symtab", ".strtab",
        ".shstrtab", ".comment", ".interp", ".gnu_debuglink",
        ".note.gnu.build-id", ".note.go.buildid"
    };
    for (size_t i = 0; i < sizeof skip / sizeof skip[0]; ++i) {
        size_t l = strlen(skip[i]);
        if (s->name_len == l && memcmp(s->name, skip[i], l) == 0)
            return 1;
    }
    if (s->name_len >= 4 && memcmp(s->name, ".got", 4) == 0)
        return 1;
    if (s->name_len >= 6 && memcmp(s->name, ".debug", 6) == 0)
        return 1;
    if (s->name_len >= 5 && memcmp(s->name, ".note", 5) == 0)
        return 1;
    return 0;
}

static int discovery_data_priority(const RexSec *s)
{
    if (s->name && s->name_len) {
        if ((s->name_len >= 12 && memcmp(s->name, ".data.rel.ro", 12) == 0)
            || (s->name_len >= 5 && memcmp(s->name, ".data", 5) == 0))
            return 0;
        if (s->name_len >= 7 && memcmp(s->name, ".rodata", 7) == 0)
            return 1;
    }
    return 2;
}

/* Scan non-executable allocated data for aligned code pointers.  Relocations
   resolve pointers in PIE/RELRO sections; raw pointers cover ET_EXEC and
   relocation-free tables. */
static void collect_data_pointer_seeds(RexFunc **arr, size_t *n, size_t *cap,
                                       FuncAddrSet *seen)
{
    load_sections();
    if (!G.sec_valid || !G.secs)
        return;
    const uint64_t budget = 4ull * 1024 * 1024;
    if (G.disc_data_bytes >= budget) {
        G.disc_data_limited = 1;
        return;
    }
    for (int pri = 0; pri < 3; ++pri) {
        for (size_t si = 0; si < G.shnum; ++si) {
            const RexSec *s = &G.secs[si];
            if (s->type != 1 || !(s->flags & 2) || (s->flags & 4))
                continue;
            if (!s->size || s->size < 8 || s->off > G.size
                || s->size > G.size - s->off)
                continue;
            if (discovery_skip_data_section(s) || discovery_data_priority(s) != pri)
                continue;
            uint64_t start = 0;
            if (s->addr & 7)
                start = (8 - (s->addr & 7)) & 7;
            uint64_t avail = s->size - start;
            uint64_t remain = budget - G.disc_data_bytes;
            if (avail > remain) {
                avail = remain;
                G.disc_data_limited = 1;
            }
            if (avail < 8)
                continue;
            const uint8_t *base = G.map + s->off + start;
            uint64_t slots = avail / 8;
            for (uint64_t k = 0; k < slots; ++k) {
                uint64_t loc = s->addr + start + k * 8;
                uint64_t ptr = rex_rd64(base + k * 8);
                if (!ptr || !analyze_is_code_va(ptr)) {
                    uint64_t resolved = 0;
                    if (!analysis_resolve_data_pointer(loc, &resolved)
                        || !resolved || !analyze_is_code_va(resolved))
                        continue;
                    ptr = resolved;
                }
                if (!discover_validate_code_start(ptr))
                    continue;
                if (!func_addr_set_add(seen, ptr))
                    continue;
                uint64_t vt = 0;
                uint32_t slot = 0;
                uint16_t src = FUNC_SRC_DATA;
                if (analysis_vtable_slot_of(loc, &vt, &slot)) {
                    src = FUNC_SRC_VTABLE;
                    G.disc_vtable_targets++;
                } else {
                    G.disc_data_targets++;
                }
                func_add(arr, n, cap, ptr, 0, NULL, 0, src, 0, 0);
                G.disc_evidence_candidates++;
                if (seen->count >= 100000)
                    break;
            }
            G.disc_data_bytes += avail;
            if (seen->count >= 100000) {
                G.disc_data_limited = 1;
                break;
            }
        }
        if (seen->count >= 100000 || G.disc_data_bytes >= budget)
            break;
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
    /* Keep the sorted table disjoint. Discovered CFG ends can spill into a
       following function when no unwind info bounds them; the next recovered
       start is the authoritative boundary for the previous function. */
    for (size_t i = 0; i + 1 < out; ++i) {
        RexFunc *f = &arr[i];
        uint64_t next = arr[i + 1].addr;
        if (next > f->addr && (f->end == 0 || f->end > next))
            f->end = next;
    }
}

static void discover_call_functions_from_entry(RexFunc **arr, size_t *n, size_t *cap);
typedef struct {
    uint64_t exec_sections;
    uint64_t exec_bytes;
    uint64_t scanned_bytes;
    uint64_t decoded_bytes;
    uint64_t instructions;
    uint64_t direct_calls;
    uint64_t indirect_calls;
    uint64_t call_targets;
    uint64_t immediate_targets;
    int scan_limited;
    int discovery_limited;
    int decoder_error;
} AnalyzeStats;
static void discover_call_functions_linear(RexFunc **arr, size_t *n, size_t *cap,
                                           int add_funcs, AnalyzeStats *stats);
static void discover_functions_recursive(RexFunc **arr, size_t *n, size_t *cap,
                                         AnalyzeStats *stats, const uint64_t *extra,
                                         size_t nextra);
static int func_cache_try_load(AnalyzeStats *stats_out);
static void func_cache_save(const AnalyzeStats *st);

static void collect_pe_functions(RexFunc **arr, size_t *n, size_t *cap)
{
    if (G.image_format != IMAGE_FMT_PE)
        return;
    /* PE32+ exception directory: every RUNTIME_FUNCTION provides exact
       function bounds. */
    uint32_t er = 0, es = 0;
    if (pe_dir(PE_DIR_EXCEPTION, &er, &es)) {
        uint64_t count = es / 12;
        if (count > 65536) count = 65536;
        for (uint64_t i = 0; i < count; ++i) {
            uint64_t off = 0, avail = 0;
            uint64_t row = er + i * 12;
            if (row > UINT32_MAX || !pe_rva_to_file((uint32_t)row, &off, &avail) || avail < 12)
                break;
            const uint8_t *p = G.map + off;
            uint32_t begin = rex_rd32(p);
            uint32_t end = rex_rd32(p + 4);
            if (!begin || end <= begin || end > G.pe_image_size
                || end > UINT64_MAX - G.pe_image_base)
                continue;
            uint64_t va = G.pe_image_base + begin;
            uint64_t eva = G.pe_image_base + end;
            if (!pe_va_is_exec(va) || !va_to_file(va, NULL, &avail) || eva - va > avail)
                continue;
            const uint8_t *nm = NULL;
            size_t nl = 0;
            uint16_t src = FUNC_SRC_PDATA;
            if (pe_export_name_for_va(va, &nm, &nl))
                src |= FUNC_SRC_SYMBOL;
            else {
                nm = NULL;
                nl = 0;
            }
            func_add(arr, n, cap, va, eva, nm, nl, src, 0, 0);
        }
    }
    pe_build_exports();
    for (size_t i = 0; i < G.npe_exports; ++i) {
        if (pe_va_is_exec(G.pe_exports[i].va))
            func_add(arr, n, cap, G.pe_exports[i].va, 0,
                     G.pe_exports[i].name, G.pe_exports[i].name_len,
                     FUNC_SRC_SYMBOL, 1, 2);
    }
    /* TLS callbacks run before the entry point. */
    uint32_t tr = 0, ts = 0;
    if (pe_dir(PE_DIR_TLS, &tr, &ts) && ts >= 40) {
        uint64_t toff = 0, tavail = 0;
        if (pe_rva_to_file(tr, &toff, &tavail) && tavail >= 40) {
            uint64_t cb_va = rex_rd64(G.map + toff + 24);
            if (cb_va >= G.pe_image_base) {
                uint64_t cb_rva = cb_va - G.pe_image_base;
                for (int i = 0; i < 32; ++i) {
                    uint64_t off = 0, avail = 0;
                    if (cb_rva > UINT32_MAX - (uint32_t)i * 8
                        || !pe_rva_to_file((uint32_t)cb_rva + (uint32_t)i * 8, &off, &avail)
                        || avail < 8)
                        break;
                    uint64_t fn = rex_rd64(G.map + off);
                    if (!fn || fn == UINT64_MAX)
                        break;
                    if (fn >= G.pe_image_base)
                        func_add(arr, n, cap, fn, 0, NULL, 0,
                                 FUNC_SRC_ENTRY | FUNC_SRC_CALL, 0, 0);
                }
            }
        }
    }
}

static void collect_macho_functions(RexFunc **arr, size_t *n, size_t *cap)
{
    if (G.image_format != IMAGE_FMT_MACHO)
        return;
    for (size_t i = 0; i < G.npe_exports; ++i) {
        const RexPeSym *s = &G.pe_exports[i];
        func_add(arr, n, cap, s->va, 0, s->name, s->name_len,
                 FUNC_SRC_SYMBOL, 1, 2);
    }
    for (size_t i = 0; i < G.nmacho_func_starts; ++i) {
        uint64_t va = G.macho_func_starts[i];
        const uint8_t *nm = NULL;
        size_t nl = 0;
        pe_export_name_for_va(va, &nm, &nl);
        func_add(arr, n, cap, va, 0, nm, nl, FUNC_SRC_FUNCSTARTS, 0, 0);
    }
}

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
    collect_pe_functions(&arr, &n, &cap);
    collect_macho_functions(&arr, &n, &cap);

    ensure_fdes_loaded();
    if (G.fdes_valid) {
        for (size_t i = 0; i < G.nfdes; ++i) {
            func_add(&arr, &n, &cap, G.fdes[i].start, G.fdes[i].end,
                     NULL, 0, FUNC_SRC_EH_FRAME, 0, 0);
        }
    }
    {
        FuncAddrSet exseen = {0};
        collect_arm_exidx_functions(&arr, &n, &cap, &exseen);
        func_addr_set_free(&exseen);
    }
    if (G.e_entry)
        func_add(&arr, &n, &cap, G.e_entry, 0, NULL, 0, FUNC_SRC_ENTRY, 0, 0);
    const RexSec *ia = G.e_type == 1 ? NULL : find_section_name(".init_array");
    if (ia) collect_array_functions(&arr, &n, &cap, ia->addr, ia->size, FUNC_SRC_INIT_ARRAY);
    const RexSec *fa = G.e_type == 1 ? NULL : find_section_name(".fini_array");
    if (fa) collect_array_functions(&arr, &n, &cap, fa->addr, fa->size, FUNC_SRC_INIT_ARRAY);
    const RexSec *pa = G.e_type == 1 ? NULL : find_section_name(".preinit_array");
    if (pa) collect_array_functions(&arr, &n, &cap, pa->addr, pa->size, FUNC_SRC_INIT_ARRAY);
    const RexSec *ct = G.e_type == 1 ? NULL : find_section_name(".ctors");
    if (ct) collect_array_functions(&arr, &n, &cap, ct->addr, ct->size, FUNC_SRC_INIT_ARRAY);
    const RexSec *dt = G.e_type == 1 ? NULL : find_section_name(".dtors");
    if (dt) collect_array_functions(&arr, &n, &cap, dt->addr, dt->size, FUNC_SRC_INIT_ARRAY);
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
    }
    for (size_t i = 0; i < G.nplts; ++i) {
        func_add(&arr, &n, &cap, G.plts[i].stub, G.plts[i].end,
                 G.plts[i].name, G.plts[i].name_len, FUNC_SRC_PLT, 1, 2);
    }
    /* Multi-evidence seeds: Go pclntab entries, relocation target metadata and
       bounded aligned pointers in allocated data/vtable sections. */
    FuncAddrSet ev = {0};
    collect_go_pclntab_functions(&arr, &n, &cap, &ev);
    collect_reloc_function_seeds(&arr, &n, &cap, &ev);
    collect_data_pointer_seeds(&arr, &n, &cap, &ev);
    func_addr_set_free(&ev);
    /* If there is no unwind/symbol coverage, recover direct call targets from
       the entry/init seeds. This keeps stripped, no-eh_frame binaries useful
       without paying full-binary discovery cost for normal binaries. */
    if (n > 0) {
        int has_func_seed = 0;
        for (size_t i = 0; i < n; ++i) {
            if (arr[i].source & (FUNC_SRC_SYMBOL | FUNC_SRC_EH_FRAME | FUNC_SRC_PDATA
                                 | FUNC_SRC_FUNCSTARTS)) {
                has_func_seed = 1;
                break;
            }
        }
        if (!has_func_seed) {
            discover_functions_recursive(&arr, &n, &cap, NULL, NULL, 0);
            discover_call_functions_from_entry(&arr, &n, &cap);
        }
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
    uint32_t syment = elf_sym_entsize();
    for (size_t si = 0; si < G.shnum; ++si) {
        const RexSec *ss = &G.secs[si];
        if (ss->type != 2 && ss->type != 11)
            continue;
        if (ss->entsize != syment || ss->off > G.size || ss->size > G.size - ss->off)
            continue;
        const RexSec *strsec = section_by_index(ss->link);
        if (!strsec || strsec->type != 3 || strsec->off > G.size
            || strsec->size > G.size - strsec->off)
            continue;
        uint64_t count = ss->size / syment;
        const uint8_t *tab = G.map + ss->off;
        for (uint64_t i = 0; i < count; ++i) {
            const uint8_t *p = tab + i * syment;
            uint16_t shndx = elf_sym_shndx(p);
            uint64_t eff = symbol_value_va(shndx, elf_sym_value(p));
            if (G.arch == REX_ARCH_ARM)
                eff &= ~1ull;
            if (eff != va)
                continue;
            uint8_t info = elf_sym_info(p);
            uint8_t ty = info & 15;
            if (ty != 2 && ty != 10)
                continue;
            if (shndx == 0)
                continue;
            uint32_t name_off = elf_sym_name(p);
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
    if (G.image_format != IMAGE_FMT_MACHO && !va_in_plt_section(va))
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
    uint32_t syment = elf_sym_entsize();
    for (size_t si = 0; si < G.shnum; ++si) {
        const RexSec *ss = &G.secs[si];
        if (ss->type != 2 && ss->type != 11)
            continue;
        if (ss->entsize != syment || ss->off > G.size || ss->size > G.size - ss->off)
            continue;
        const RexSec *strsec = section_by_index(ss->link);
        if (!strsec || strsec->type != 3 || strsec->off > G.size
            || strsec->size > G.size - strsec->off)
            continue;
        uint64_t count = ss->size / syment;
        const uint8_t *tab = G.map + ss->off;
        for (uint64_t i = 0; i < count; ++i) {
            const uint8_t *p = tab + i * syment;
            uint8_t info = elf_sym_info(p);
            uint8_t ty = info & 15;
            if (ty != 2 && ty != 10)
                continue;
            uint16_t shndx = elf_sym_shndx(p);
            if (shndx == 0)
                continue;
            uint64_t val = symbol_value_va(shndx, elf_sym_value(p));
            if (G.arch == REX_ARCH_ARM)
                val &= ~1ull;
            uint64_t sz = elf_sym_size(p);
            if (!val || sz == 0 || va < val || va - val >= sz)
                continue;
            const uint8_t *nm = NULL;
            size_t nl = 0;
            str_at(G.map + strsec->off, (size_t)strsec->size, elf_sym_name(p), &nm, &nl);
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

static void ensure_functions_expanded(void);

static int fast_resolve_func(uint64_t va, RexFunc *out, int allow_address_fallback)
{
    memset(out, 0, sizeof *out);
    if (G.image_format == IMAGE_FMT_PE || G.image_format == IMAGE_FMT_MACHO) {
        size_t idx = 0;
        if (func_find_containing(va, &idx) || func_find_exact(va, &idx)) {
            *out = G.funcs[idx];
            return 1;
        }
    }
    if (G.funcs_expanded) {
        size_t idx = 0;
        if (func_find_containing(va, &idx) || func_find_exact(va, &idx)) {
            *out = G.funcs[idx];
            return 1;
        }
    }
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
                if (!G.funcs_expanded) {
                    ensure_functions_expanded();
                    size_t idx = 0;
                    if (func_find_containing(va, &idx) || func_find_exact(va, &idx)) {
                        *out = G.funcs[idx];
                        return 1;
                    }
                }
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
    if (G.e_entry && start == G.e_entry) src |= FUNC_SRC_ENTRY;
    if (!src) src = FUNC_SRC_ADDR;
    out->source = src;
    return 1;
}

/* Forward declarations for CFG used by optional discovery. */
typedef struct {
    uint64_t va;
    uint64_t file_off;
    uint64_t code_target[2];
    uint8_t code_target_count;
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
    uint8_t entry_size;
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

enum {
    JTO_NOP = 0,
    JTO_CMP,
    JTO_SUB,
    JTO_LEA,
    JTO_MOV_IMM,
    JTO_MOV_REG,
    JTO_MOV_NOIDX,
    JTO_MOV_MEM_IDX,
    JTO_MOV_OTHER,
    JTO_AND,
    JTO_ADD,
    JTO_CALL,
    JTO_CLEAR,
};

#define JTM_UNKNOWN 0xff
#define JTM_RIP 0xfe
#define JTM_ABS 0xfd

typedef struct {
    uint64_t val;
    uint8_t kind;
    uint8_t dst;
    uint8_t src_type;
    uint8_t src_reg;
    uint8_t mem_index;
    uint8_t mem_base;
    uint8_t mem_size;
    uint8_t mem_scale;
    uint8_t sign_extend;
    uint8_t indirect_jmp;
} RJtOp;

typedef struct {
    uint64_t range_start;
    uint64_t range_end;
    uint64_t call_site;
    uint64_t landing_pad;
    uint64_t action;
    int64_t type_index;
    uint8_t cleanup;
} REhEdge;

typedef struct {
    uint64_t site;
    uint64_t block;
    char mnemonic[32];
    char operands[128];
    char reason[32];
    uint8_t resolved;
} RUnresolvedJump;

typedef struct {
    RBlock *blocks;
    size_t nblocks, capblocks;
    RInsn *insns;
    size_t ninsns, capinsns;
    RJtOp *jtops;
    size_t njtops, capjtops;
    uint64_t *block_hash_keys;
    uint32_t *block_hash_vals;
    size_t block_hash_cap;
    uint32_t *bsorted;
    size_t nbsorted, capbsorted;
    uint64_t *cmp_keys;
    uint32_t *cmp_vals;
    uint16_t *cmp_entries;
    size_t ncmp_entries, capcmp_entries;
    size_t cmp_hash_cap;
    RCall *calls;
    size_t ncalls, capcalls;
    RJumpTable *jtables;
    size_t njtables, capjtables;
    REhEdge *eh_edges;
    size_t neh_edges, capeh_edges;
    int eh_parsed;
    int eh_truncated;
    RUnresolvedJump *unresolved_jumps;
    size_t nunresolved_jumps, capunresolved_jumps;
    int unresolved_truncated;
    uint64_t func_start;
    uint64_t func_end;
    uint64_t computed_end;
    uint64_t bytes_decoded;
    int light;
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
    free(cfg->eh_edges);
    free(cfg->unresolved_jumps);
    free(cfg->blocks);
    free(cfg->block_hash_keys);
    free(cfg->block_hash_vals);
    free(cfg->bsorted);
    free(cfg->cmp_keys);
    free(cfg->cmp_vals);
    free(cfg->cmp_entries);
    free(cfg->insns);
    free(cfg->jtops);
    free(cfg->calls);
    memset(cfg, 0, sizeof *cfg);
}

enum {
    ICONF_UNKNOWN = 0,
    ICONF_EXACT = 1,
    ICONF_VTABLE = 2,
    ICONF_HEURISTIC = 3,
    ICONF_NONE = 255,
};

static const char *call_confidence_str(uint8_t c)
{
    switch (c) {
    case ICONF_EXACT: return "exact";
    case ICONF_VTABLE: return "vtable";
    case ICONF_HEURISTIC: return "heuristic";
    default: return "unknown";
    }
}

typedef struct {
    uint64_t site;
    uint64_t target;
    uint64_t vtable;
    uint32_t slot;
    uint8_t confidence;
    uint8_t kind; /* 0 constant, 1 vtable, 2 heuristic table */
} VCallEdge;

typedef struct {
    VCallEdge *items;
    size_t nitems, capitems;
    int truncated;
} VCallResult;

static int analysis_resolve_data_pointer(uint64_t va, uint64_t *out);
static int analysis_vtable_slot_of(uint64_t slot_va, uint64_t *vtable_out,
                                   uint32_t *slot_out);
static int analysis_target_in_vtable(uint64_t target);
static int analysis_resolve_indirect_calls(const CFG *cfg, uint64_t func_addr,
                                           VCallResult *out);
static void analysis_vcall_result_free(VCallResult *r);

static int cfg_parse(uint64_t start, uint64_t end, CFG *cfg);
static int cfg_parse_light(uint64_t start, uint64_t end, CFG *cfg);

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
        if (cfg_parse_light(fn, 0, &cfg) == 0) {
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

static int analyze_is_code_va_slow(uint64_t va)
{
    if (!va && G.image_format != IMAGE_FMT_MACHO)
        return 0;
    if (!G.sec_loaded)
        load_sections();
    if (G.sec_valid && G.secs) {
        if (G.exec_range_count < 0) {
            for (uint32_t i = 0; i < G.shnum; ++i) {
                const RexSec *sc = &G.secs[i];
                if ((sc->flags & 4) && sc->type != 8 && va >= sc->addr
                    && va - sc->addr < sc->size)
                    return 1;
            }
        }
        return 0;
    }
    return is_exec_va(va);
}

static inline int analyze_is_code_va(uint64_t va)
{
    if (!va && G.image_format != IMAGE_FMT_MACHO)
        return 0;
    if (G.sec_loaded && G.sec_valid && G.secs && G.exec_range_count >= 0) {
        for (int i = 0; i < G.exec_range_count; ++i) {
            const uint64_t start = G.exec_ranges[i].addr;
            if (va >= start && va - start < G.exec_ranges[i].size)
                return 1;
        }
        return 0;
    }
    return analyze_is_code_va_slow(va);
}

static int plausible_func_start(uint64_t va)
{
    if (!va || !analyze_is_code_va(va))
        return 0;
    uint64_t off = 0, avail = 0;
    if (!va_to_file(va, &off, &avail) || avail < 3)
        return 0;
    const uint8_t *p = G.map + off;
    if (avail >= 4 && p[0] == 0xf3 && p[1] == 0x0f && p[2] == 0x1e
        && (p[3] == 0xfa || p[3] == 0xfb))
        return 1; /* endbr64/endbr32 */
    if (p[0] == 0x55)
        return 1; /* push rbp */
    if (p[0] == 0x53)
        return 1; /* push rbx */
    if (p[0] == 0x48 && p[1] == 0x89 && p[2] == 0xe5)
        return 1; /* mov rbp, rsp */
    if (p[0] == 0x48 && (p[1] == 0x83 || p[1] == 0x81) && p[2] == 0xec)
        return 1; /* sub rsp, imm */
    if (p[0] == 0x48 && (p[1] == 0x83 || p[1] == 0x81) && p[2] == 0xe4)
        return 1; /* and rsp, -align */
    if (p[0] == 0x41 && p[1] >= 0x54 && p[1] <= 0x57)
        return 1; /* push r12-r15 */
    if (p[0] == 0x4c && p[1] == 0x8b && p[2] == 0xdc)
        return 1; /* mov r11, rsp variants in hand-written asm */
    return 0;
}

static int plausible_tail_target(uint64_t va)
{
    if (!va || !analyze_is_code_va(va))
        return 0;
    if (plausible_func_start(va))
        return 1;
    uint64_t es = 0, ee = 0;
    if (eh_lookup(va, &es, &ee) && es == va)
        return 1;
    const uint8_t *nm = NULL;
    size_t nl = 0;
    if (symbol_name_for_va(va, &nm, &nl, NULL, NULL))
        return 1;
    return (va & 15) == 0 && discover_decode_terminal(va, 8);
}

static void analyze_add_start(uint64_t **starts, size_t *n, size_t *cap, uint64_t va)
{
    if (!analyze_is_code_va(va))
        return;
    if (*n == *cap) {
        size_t nc = *cap ? *cap * 2 : 256;
        uint64_t *ns = realloc(*starts, nc * sizeof *ns);
        if (!ns)
            return;
        *starts = ns;
        *cap = nc;
    }
    if (*n < *cap)
        (*starts)[(*n)++] = va;
}

static int analyze_u64_compare(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y ? 1 : 0;
}

static void call_starts_add(uint64_t va)
{
    if (!analyze_is_code_va(va))
        return;
    if (G.ncall_starts == G.capcall_starts) {
        size_t nc = G.capcall_starts ? G.capcall_starts * 2 : 512;
        uint64_t *ns = realloc(G.call_starts, nc * sizeof *ns);
        if (!ns)
            return;
        G.call_starts = ns;
        G.capcall_starts = nc;
    }
    G.call_starts[G.ncall_starts++] = va;
}

static void call_starts_finish(void)
{
    if (!G.call_starts || !G.ncall_starts)
        return;
    qsort(G.call_starts, G.ncall_starts, sizeof *G.call_starts, analyze_u64_compare);
    size_t out = 1;
    for (size_t i = 1; i < G.ncall_starts; ++i) {
        if (G.call_starts[i] != G.call_starts[out - 1])
            G.call_starts[out++] = G.call_starts[i];
    }
    G.ncall_starts = out;
}

static int call_start_exists(uint64_t va)
{
    if (!G.call_starts || !G.ncall_starts)
        return 0;
    size_t lo = 0, hi = G.ncall_starts;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (G.call_starts[mid] < va)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo < G.ncall_starts && G.call_starts[lo] == va;
}

static uint64_t next_call_start_after(uint64_t va)
{
    if (!G.call_starts || !G.ncall_starts)
        return 0;
    size_t lo = 0, hi = G.ncall_starts;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (G.call_starts[mid] <= va)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo < G.ncall_starts ? G.call_starts[lo] : 0;
}

static void discover_call_functions_linear(RexFunc **arr, size_t *n, size_t *cap,
                                           int add_funcs, AnalyzeStats *stats);

static void ensure_call_starts(void)
{
    if (G.call_starts_loaded)
        return;
    AnalyzeStats st;
    memset(&st, 0, sizeof st);
    discover_call_functions_linear(NULL, NULL, NULL, 0, &st);
    if (!G.call_starts_loaded) {
        G.call_starts_loaded = 1;
        call_starts_finish();
    }
}

static int x86_direct_call_target(const cs_insn *ci, uint64_t *target)
{
    if (!arch_is_x86())
        return arch_insn_direct_call_target(ci, target);
    if (ci->id != X86_INS_CALL || ci->size < 5)
        return 0;
    const uint8_t *b = ci->bytes;
    size_t k = 0;
    while (k < ci->size) {
        uint8_t c = b[k];
        if (c == 0x66 || c == 0x67 || c == 0xf0 || c == 0xf2 || c == 0xf3
            || c == 0x2e || c == 0x36 || c == 0x3e || c == 0x26
            || c == 0x64 || c == 0x65) {
            k++;
            continue;
        }
        break;
    }
    if (k + 5 != ci->size || b[k] != 0xe8)
        return 0;
    int32_t rel = (int32_t)((uint32_t)b[k + 1] | ((uint32_t)b[k + 2] << 8)
                            | ((uint32_t)b[k + 3] << 16) | ((uint32_t)b[k + 4] << 24));
    uint64_t resolved = 0;
    uint64_t next = ci->address + ci->size;
    if (G.coff_object
        && coff_reloc_target(ci->address, ci->address + k + 1, &resolved)) {
        *target = resolved;
    } else if (etrel_rip_target(ci->address, ci->address + k + 1, next, &resolved)) {
        *target = resolved;
    } else if (rel == 0 && G.e_type == 1) {
        return 0; /* PIC thunk call to the next instruction */
    } else {
        *target = next + (int64_t)rel;
    }
    return 1;
}

typedef struct {
    const uint8_t *code;
    size_t len;
    uint64_t addr;
    AnalyzeStats *stats;
    uint64_t *targets;
    size_t ntargets, captargets;
    int collect;
} LinearTask;

/* Worker using local cs_insn allocation to avoid shared global handles. */
static void linear_task_scan(LinearTask *t)
{
    csh h = 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) {
        t->stats->decoder_error = 1;
        return;
    }
    cs_option(h, CS_OPT_SYNTAX, CS_OPT_SYNTAX_INTEL);
    cs_insn *insn = cs_malloc(h);
    if (!insn) { cs_close(&h); t->stats->decoder_error = 1; return; }
    const uint8_t *ptr = t->code;
    size_t left = t->len;
    uint64_t addr = t->addr;
    while (left > 0) {
        if (analysis_time_exceeded()) { t->stats->scan_limited = 1; break; }
        uint64_t before_left = left;
        if (!cs_disasm_iter(h, &ptr, &left, &addr, insn)) {
            if (cs_errno(h) != CS_ERR_OK) t->stats->decoder_error = 1;
            else t->stats->decoder_error = 1;
            break;
        }
        uint64_t used = before_left - left;
        t->stats->scanned_bytes += used;
        t->stats->decoded_bytes += used;
        t->stats->instructions++;
        if (insn->id == X86_INS_CALL) {
            uint64_t target = 0;
            if (x86_direct_call_target(insn, &target)) {
                t->stats->direct_calls++;
                if (analyze_is_code_va(target)) {
                    t->stats->call_targets++;
                    if (t->collect) {
                        if (t->ntargets == t->captargets) {
                            size_t nc = t->captargets ? t->captargets * 2 : 64;
                            uint64_t *na = realloc(t->targets, nc * sizeof *na);
                            if (!na) break;
                            t->targets = na;
                            t->captargets = nc;
                        }
                        t->targets[t->ntargets++] = target;
                    }
                }
            } else {
                t->stats->indirect_calls++;
            }
        }
    }
    cs_free(insn, 1);
    cs_close(&h);
}

static void *linear_thread_main(void *arg)
{
    linear_task_scan((LinearTask *)arg);
    return NULL;
}

static void discover_call_functions_linear(RexFunc **arr, size_t *n, size_t *cap,
                                           int add_funcs, AnalyzeStats *stats)
{
    (void)arr; (void)n; (void)cap; (void)add_funcs;
    AnalyzeStats local;
    memset(&local, 0, sizeof local);
    if (!stats)
        stats = &local;
    load_sections();
    load_phdrs();
    if (!G.sec_valid || !G.secs) {
        stats->scan_limited = 1;
        return;
    }
    if (!scan_ensure_handle()) {
        stats->decoder_error = 1;
        return;
    }
    int collect_starts = !G.call_starts_loaded;
    if (collect_starts)
        G.call_starts_loaded = 1;
    const uint64_t budget = 16ull * 1024 * 1024;
    if (g_threads > 1 && G.shnum > 1 && arch_is_x86()) {
        LinearTask tasks[16];
        size_t ntasks = 0;
        uint64_t assigned = 0;
        uint64_t total_exec = 0;
        for (size_t si = 0; si < G.shnum; ++si) {
            const RexSec *sec = &G.secs[si];
            if (!(sec->flags & 4) || !(sec->flags & 2) || sec->type == 8
                || sec->size == 0 || sec->off > G.size || sec->size > G.size - sec->off)
                continue;
            total_exec += sec->size;
            if (assigned >= budget) break;
            if (ntasks >= 16) break;
            uint64_t avail = sec->size;
            if (avail > budget - assigned) avail = budget - assigned;
            stats->exec_sections++;
            stats->exec_bytes += sec->size;
            LinearTask *t = &tasks[ntasks];
            memset(t, 0, sizeof *t);
            t->code = G.map + sec->off;
            t->len = (size_t)avail;
            t->addr = sec->addr;
            t->collect = collect_starts;
            ntasks++;
            assigned += avail;
        }
        if (ntasks >= 2 && total_exec >= 4096) {
            AnalyzeStats tstats[16];
            for (size_t i = 0; i < ntasks; ++i) { memset(&tstats[i], 0, sizeof tstats[i]); tasks[i].stats = &tstats[i]; }
            pthread_t tids[16];
            int made[16];
            int want = g_threads < (int)ntasks ? g_threads : (int)ntasks;
            /* Bounded batches of at most g_threads workers. */
            for (size_t base = 0; base < ntasks; base += (size_t)want) {
                size_t end = base + (size_t)want;
                if (end > ntasks) end = ntasks;
                for (size_t i = base; i < end; ++i) {
                    made[i] = pthread_create(&tids[i], NULL, linear_thread_main, &tasks[i]) == 0;
                }
                for (size_t i = base; i < end; ++i) {
                    if (made[i]) pthread_join(tids[i], NULL);
                    else linear_task_scan(&tasks[i]);
                }
            }
            for (size_t i = 0; i < ntasks; ++i) {
                stats->scanned_bytes += tstats[i].scanned_bytes;
                stats->decoded_bytes += tstats[i].decoded_bytes;
                stats->instructions += tstats[i].instructions;
                stats->direct_calls += tstats[i].direct_calls;
                stats->indirect_calls += tstats[i].indirect_calls;
                stats->call_targets += tstats[i].call_targets;
                if (tstats[i].scan_limited) stats->scan_limited = 1;
                if (tstats[i].decoder_error) stats->decoder_error = 1;
                if (collect_starts) {
                    for (size_t k = 0; k < tasks[i].ntargets; ++k)
                        call_starts_add(tasks[i].targets[k]);
                    free(tasks[i].targets);
                }
            }
            if (collect_starts) call_starts_finish();
            return;
        }
        memset(stats, 0, sizeof *stats);
    }
    for (size_t si = 0; si < G.shnum; ++si) {
        const RexSec *sec = &G.secs[si];
        if (!(sec->flags & 4) || !(sec->flags & 2))
            continue;
        if (sec->type == 8 || sec->size < 1 || sec->off > G.size
            || sec->size > G.size - sec->off)
            continue;
        stats->exec_sections++;
        stats->exec_bytes += sec->size;
        if (stats->scanned_bytes >= budget) {
            stats->scan_limited = 1;
            break;
        }
        uint64_t avail = sec->size;
        if (avail > budget - stats->scanned_bytes)
            avail = budget - stats->scanned_bytes;
        const uint8_t *ptr = G.map + sec->off;
        size_t left = (size_t)avail;
        uint64_t addr = sec->addr;
        if (G.arch == REX_ARCH_ARM) {
            G.scan_want_thumb = arm_thumb_at(sec->addr);
            if (scan_ensure_handle()) {
                ptr = G.map + sec->off;
                left = (size_t)avail;
                addr = sec->addr;
            }
        }
        while (left > 0) {
            uint64_t before_left = left;
            uint64_t before_addr = addr;
            if (G.arch == REX_ARCH_ARM && g_narm_map > 0) {
                int want = arm_thumb_at(addr);
                if (want != G.scan_want_thumb) {
                    G.scan_want_thumb = want;
                    if (!scan_ensure_handle()) { stats->decoder_error = 1; break; }
                }
            }
            if (!cs_disasm_iter(G.scan_handle, &ptr, &left, &addr, G.scan_insn)) {
                if (arch_is_arm()) {
                    /* ARM literal pools/alignment data can appear inside an
                       executable section; resynchronize on the next
                       instruction-sized boundary instead of failing the scan.
                       Reset the decoder after an invalid encoding so Capstone
                       does not keep a sticky error state. */
                    if (cs_errno(G.scan_handle) != CS_ERR_OK) {
                        scan_reset_handle();
                        if (!scan_ensure_handle()) { stats->decoder_error = 1; break; }
                    }
                    unsigned step = (G.arch == REX_ARCH_ARM
                                     && (G.scan_want_thumb || G.thumb_entry)) ? 2u : 4u;
                    if (left <= step) break;
                    /* Re-fetch pointer/address in case the decoder state failed
                       before consuming this instruction. */
                    ptr = G.map + sec->off + (addr - sec->addr);
                    left = (size_t)(avail - (addr - sec->addr));
                    if (left <= step) break;
                    ptr += step;
                    left -= step;
                    addr += step;
                    stats->scanned_bytes += step;
                    continue;
                }
                if (cs_errno(G.scan_handle) != CS_ERR_OK) {
                    stats->decoder_error = 1;
                    scan_reset_handle();
                    break;
                }
                stats->decoder_error = 1;
                break;
            }
            uint64_t used = before_left - left;
            (void)before_addr;
            stats->scanned_bytes += used;
            stats->decoded_bytes += used;
            stats->instructions++;
            const cs_insn *ci = G.scan_insn;
            uint64_t target = 0;
            if (arch_insn_is_call(ci)) {
                if (x86_direct_call_target(ci, &target)) {
                    stats->direct_calls++;
                    if (analyze_is_code_va(target)) {
                        stats->call_targets++;
                        if (collect_starts)
                            call_starts_add(target);
                    }
                } else {
                    stats->indirect_calls++;
                }
            }
            if (stats->scanned_bytes >= budget) {
                stats->scan_limited = 1;
                break;
            }
        }
        if (stats->scan_limited || stats->decoder_error)
            break;
    }
    if (collect_starts)
        call_starts_finish();
}

static FuncAddrSet g_func_seen;
static int bytes_are_padding(uint64_t va, uint64_t len);
static int bytes_are_nop_padding(uint64_t va, uint64_t len);

static void funcs_reset_seen(void)
{
    free(g_func_seen.keys);
    memset(&g_func_seen, 0, sizeof g_func_seen);
}

static int fde_gap_needs_parse(const RexFunc *f)
{
    if (!(f->source & FUNC_SRC_EH_FRAME) || f->end <= f->addr)
        return 0;
    uint64_t hard_end = 0, nxt = 0;
    if (eh_next_start(f->addr, &nxt) && nxt > f->addr && nxt - f->addr < (1ull << 24))
        hard_end = nxt;
    uint64_t cnext = next_call_start_after(f->addr);
    if (cnext > f->addr && cnext - f->addr < (1ull << 24)
        && (!hard_end || cnext < hard_end))
        hard_end = cnext;
    if (!hard_end || hard_end <= f->end)
        return 0;
    uint64_t gap = hard_end - f->end;
    if (gap > 4096)
        return 1;
    return !(bytes_are_padding(f->end, gap) || bytes_are_nop_padding(f->end, gap));
}

static void discover_functions_recursive(RexFunc **arr, size_t *n, size_t *cap,
                                         AnalyzeStats *stats, const uint64_t *extra,
                                         size_t nextra)
{
    AnalyzeStats local;
    memset(&local, 0, sizeof local);
    if (!stats) stats = &local;
    load_sections();
    load_phdrs();
    if (!G.sec_valid || !G.secs || !cfg_ensure_handle())
        return;
    ensure_call_starts();
    enum { FUNC_QMAX = 16384 };
    uint64_t *queue = malloc(FUNC_QMAX * sizeof *queue);
    if (!queue) return;
    size_t qn = 0, qi = 0;
    #define RECUR_PUSH(VA) do { \
        uint64_t _v = (VA); \
        if (analyze_is_code_va(_v) && func_addr_set_add(&g_func_seen, _v) && qn < FUNC_QMAX) \
            queue[qn++] = _v; \
    } while (0)
    if (extra) {
        for (size_t i = 0; i < nextra && qn < FUNC_QMAX; ++i)
            RECUR_PUSH(extra[i]);
    } else {
        if (G.e_entry) RECUR_PUSH(G.e_entry);
        if (G.dyn.loaded) {
            uint64_t arrays[3] = { G.dyn.init_array, G.dyn.fini_array, G.dyn.preinit_array };
            uint64_t sizes[3] = { G.dyn.init_arraysz, G.dyn.fini_arraysz, G.dyn.preinit_arraysz };
            for (int ai = 0; ai < 3; ++ai) {
                for (uint64_t off = 0; off + 8 <= sizes[ai]; off += 8) {
                    uint64_t ptr = 0;
                    if (!read_u64_va(arrays[ai] + off, &ptr)) break;
                    RECUR_PUSH(ptr);
                }
            }
            if (G.dyn.init) RECUR_PUSH(G.dyn.init);
            if (G.dyn.fini) RECUR_PUSH(G.dyn.fini);
        }
        for (size_t i = 0; i < G.nplts; ++i)
            RECUR_PUSH(G.plts[i].stub);
        /* Seed every direct-call target found by the linear executable sweep.
           This covers functions living in cold/unreachable-from-entry partitions
           whose callers are only reachable through tables or other late-discovery
           paths, and keeps discovery deterministic regardless of query order. */
        for (size_t i = 0; i < G.ncall_starts && qn < FUNC_QMAX; ++i) {
            uint64_t cs = G.call_starts[i];
            uint64_t es = 0, ee = 0;
            if (eh_lookup(cs, &es, &ee)) {
                if (es == cs) {
                    /* FDE-covered start: already in the table with authoritative
                       bounds; mark its call source without re-parsing its CFG. */
                    func_add(arr, n, cap, cs, 0, NULL, 0, FUNC_SRC_CALL, 0, 0);
                    continue;
                }
                if (!va_in_plt_section(cs))
                    continue; /* internal landing pad or local label */
                /* PLT/GOT thunks can live inside a shared FDE range. */
            }
            RECUR_PUSH(cs);
            func_add(arr, n, cap, cs, 0, NULL, 0, FUNC_SRC_CALL, 0, 0);
        }
        for (size_t i = 0; i < *n && qn < FUNC_QMAX; ++i) {
            const RexFunc *sf = &(*arr)[i];
            if (sf->source & (FUNC_SRC_SYMBOL | FUNC_SRC_ENTRY | FUNC_SRC_INIT_ARRAY
                              | FUNC_SRC_PLT | FUNC_SRC_PDATA | FUNC_SRC_FUNCSTARTS))
                RECUR_PUSH(sf->addr);
            else if (fde_gap_needs_parse(sf))
                RECUR_PUSH(sf->addr);
        }
    }
    const uint64_t byte_budget = 16ull * 1024 * 1024;
    uint64_t decoded = 0;
    while (qi < qn && decoded < byte_budget) {
        uint64_t fn = queue[qi++];
        CFG cfg;
        if (!cfg_parse_light(fn, 0, &cfg)) {
            cfg_free(&cfg);
            continue;
        }
        decoded += cfg.bytes_decoded;
        if (cfg.computed_end > fn) {
            for (size_t fi = 0; fi < *n; ++fi) {
                if ((*arr)[fi].addr == fn) {
                    if (cfg.computed_end > (*arr)[fi].end)
                        (*arr)[fi].end = cfg.computed_end;
                    break;
                }
            }
        }
        for (size_t ci = 0; ci < cfg.ncalls; ++ci) {
            const RCall *c = &cfg.calls[ci];
            if (c->direct && c->target && analyze_is_code_va(c->target)) {
                uint64_t es = 0, ee = 0;
                if (eh_lookup(c->target, &es, &ee) && es == c->target) {
                    /* Mark called FDE functions without parsing their full CFG. */
                    func_add(arr, n, cap, c->target, 0, NULL, 0, FUNC_SRC_CALL, 0, 0);
                    continue;
                }
                if (c->tail && !plausible_tail_target(c->target))
                    continue; /* tail jump into a cold block/unvalidated target */
                if (func_addr_set_add(&g_func_seen, c->target) && qn < FUNC_QMAX) {
                    queue[qn++] = c->target;
                    func_add(arr, n, cap, c->target, 0, NULL, 0, FUNC_SRC_CALL, 0, 0);
                    if (c->tail)
                        G.disc_tail_targets++;
                }
            }
        }
        for (size_t ii = 0; ii < cfg.ninsns; ++ii) {
            const RInsn *ri = &cfg.insns[ii];
            for (uint8_t ti = 0; ti < ri->code_target_count; ++ti) {
                uint64_t target = ri->code_target[ti];
                uint64_t es = 0, ee = 0;
                if (eh_lookup(target, &es, &ee)) {
                    if (es != target)
                        continue; /* internal label/code pointer inside a known FDE */
                    stats->immediate_targets++;
                    func_add(arr, n, cap, target, 0, NULL, 0, FUNC_SRC_CALL, 0, 0);
                    continue;
                }
                if (!plausible_tail_target(target))
                    continue;
                stats->immediate_targets++;
                if (func_addr_set_add(&g_func_seen, target) && qn < FUNC_QMAX) {
                    queue[qn++] = target;
                    func_add(arr, n, cap, target, 0, NULL, 0, FUNC_SRC_CALL, 0, 0);
                }
            }
        }
        cfg_free(&cfg);
    }
    if (decoded >= byte_budget && qi < qn)
        stats->discovery_limited = 1;
    #undef RECUR_PUSH
    free(queue);
}

static int gap_scan_first_code(uint64_t ga, uint64_t gb, uint64_t *out)
{
    if (ga >= gb)
        return 0;
    uint64_t off = 0, avail = 0;
    if (!va_to_file(ga, &off, &avail) || !avail)
        return 0;
    if (avail > gb - ga)
        avail = gb - ga;
    const uint8_t *ptr = G.map + off;
    size_t left = (size_t)avail;
    uint64_t va = ga;
    if (!cfg_ensure_handle())
        return 0;
    while (left > 0) {
        uint8_t b = ptr[0];
        if (b == 0 || b == 0x90 || b == 0xcc) {
            ptr++; left--; va++;
            continue;
        }
        uint64_t cur = va;
        if (!cs_disasm_iter(G.cfg_handle, &ptr, &left, &va, G.cfg_insn))
            return 0;
        const cs_insn *ci = G.cfg_insn;
        if (!strcmp(ci->mnemonic, "nop") || !strcmp(ci->mnemonic, "int3"))
            continue;
        if (out) *out = cur;
        return 1;
    }
    return 0;
}

static int gap_scan_collect(uint64_t *seeds, size_t *nseeds, size_t cap)
{
    load_sections();
    load_phdrs();
    if (!G.sec_valid || !G.secs || !G.funcs)
        return 0;
    size_t added = 0;
    for (size_t si = 0; si < G.shnum; ++si) {
        const RexSec *sec = &G.secs[si];
        if (!(sec->flags & 4) || !(sec->flags & 2) || sec->type == 8
            || sec->size == 0 || sec->off > G.size || sec->size > G.size - sec->off)
            continue;
        uint64_t pos = sec->addr;
        if (pos > UINT64_MAX - sec->size)
            continue;
        uint64_t end = sec->addr + sec->size;
        for (size_t fi = 0; fi <= G.nfuncs; ++fi) {
            uint64_t next = end;
            if (fi < G.nfuncs) {
                const RexFunc *f = &G.funcs[fi];
                if (f->addr <= pos) {
                    if (f->end > pos) pos = f->end;
                    continue;
                }
                if (f->addr < end) next = f->addr;
                else fi = G.nfuncs; /* break after gap to section end */
            }
            if (next > pos) {
                uint64_t cand = 0;
                if (gap_scan_first_code(pos, next, &cand)) {
                    int dup = 0;
                    for (size_t k = 0; k < *nseeds; ++k)
                        if (seeds[k] == cand) { dup = 1; break; }
                    if (!dup && *nseeds < cap)
                        seeds[(*nseeds)++] = cand;
                    added++;
                }
            }
            if (fi >= G.nfuncs) break;
            if (G.funcs && fi < G.nfuncs) {
                const RexFunc *f = &G.funcs[fi];
                if (f->end > pos) pos = f->end;
                if (pos >= end) break;
            }
        }
    }
    return (int)added;
}

static int bytes_are_padding(uint64_t va, uint64_t len)
{
    if (!len || len > 4096)
        return 0;
    uint64_t off = 0, avail = 0;
    if (!va_to_file(va, &off, &avail) || avail < len || !cfg_ensure_handle())
        return 0;
    const uint8_t *ptr = G.map + off;
    size_t left = (size_t)len;
    uint64_t cur = va;
    while (left > 0) {
        if (*ptr == 0 || *ptr == 0x90 || *ptr == 0xcc) {
            ptr++; left--; cur++;
            continue;
        }
        if (!cs_disasm_iter(G.cfg_handle, &ptr, &left, &cur, G.cfg_insn))
            return 0;
        const cs_insn *ci = G.cfg_insn;
        if (strcmp(ci->mnemonic, "nop") && strcmp(ci->mnemonic, "int3"))
            return 0;
    }
    return 1;
}

static int bytes_are_nop_padding(uint64_t va, uint64_t len)
{
    if (!len || len > 4096)
        return 0;
    uint64_t off = 0, avail = 0;
    if (!va_to_file(va, &off, &avail) || avail < len)
        return 0;
    const uint8_t *p = G.map + off;
    int saw_nop = 0;
    for (uint64_t i = 0; i < len; ++i) {
        uint8_t b = p[i];
        /* GNU multi-byte NOP opcodes/prefixes and zero padding; a trailing
           FDE can start one byte inside a long NOP (seen in libc). */
        if (b == 0x0f || b == 0x1f || b == 0x66 || b == 0x2e || b == 0x90
            || b == 0x84 || b == 0x00 || b == 0xcc || (b >= 0x40 && b <= 0x4f)) {
            if (b != 0x00 && b != 0xcc) saw_nop = 1;
            continue;
        }
        return 0;
    }
    return saw_nop;
}

static void absorb_padding_gaps(void)
{
    if (!G.funcs || G.nfuncs < 2)
        return;
    for (size_t i = 0; i + 1 < G.nfuncs; ++i) {
        RexFunc *f = &G.funcs[i];
        uint64_t next = G.funcs[i + 1].addr;
        if (f->end > 0 && next > f->end && next - f->end <= 4096
            && is_exec_va(f->end) && is_exec_va(next - 1)
            && (bytes_are_padding(f->end, next - f->end)
                || bytes_are_nop_padding(f->end, next - f->end)))
            f->end = next;
    }
}

static void expand_gap_functions(AnalyzeStats *stats)
{
    uint64_t *seeds = malloc(1024 * sizeof *seeds);
    if (!seeds)
        return;
    for (int round = 0; round < 32; ++round) {
        size_t ns = 0;
        int found = gap_scan_collect(seeds, &ns, 1024);
        if (!found || ns == 0)
            break;
        for (size_t i = 0; i < ns; ++i)
            func_add(&G.funcs, &G.nfuncs, &G.capfuncs, seeds[i], 0, NULL, 0,
                     FUNC_SRC_GAP, 0, 0);
        G.disc_gap_functions += ns;
        discover_functions_recursive(&G.funcs, &G.nfuncs, &G.capfuncs, stats,
                                     seeds, ns);
        merge_functions(G.funcs, G.nfuncs);
    }
    free(seeds);
    absorb_padding_gaps();
}

static void ensure_functions_expanded(void)
{
    if (G.funcs_expanded)
        return;
    if (func_cache_try_load(NULL))
        return;
    ensure_funcs_loaded();
    if (!G.base_func_count_set) {
        G.base_func_count = G.nfuncs;
        G.base_func_count_set = 1;
    }
    AnalyzeStats st;
    memset(&st, 0, sizeof st);
    discover_functions_recursive(&G.funcs, &G.nfuncs, &G.capfuncs, &st, NULL, 0);
    if (G.funcs && G.nfuncs)
        merge_functions(G.funcs, G.nfuncs);
    expand_gap_functions(&st);
    G.funcs_expanded = 1;
}
