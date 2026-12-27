/* First-class import-slot model across PE, ELF and Mach-O.

   The table is built lazily from existing image metadata and kept sorted by
   slot VA so refs/callers/search_instructions can resolve an addressable
   IAT/GOT/bind slot in O(log n). Import slots themselves remain non-code
   data; callers/refs resolve instructions that reference them. */

static int imp_name_eq(const uint8_t *a, size_t al, const uint8_t *b, size_t bl,
                       int ignore_case)
{
    if (al != bl)
        return 0;
    if (!ignore_case)
        return !al || memcmp(a, b, al) == 0;
    for (size_t i = 0; i < al; ++i) {
        uint8_t ca = a[i], cb = b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (uint8_t)(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = (uint8_t)(cb + 32);
        if (ca != cb)
            return 0;
    }
    return 1;
}

static int imp_name_contains(const uint8_t *hay, size_t hl, const uint8_t *q,
                             size_t ql, int ignore_case)
{
    if (!ql)
        return 1;
    if (ql > hl)
        return 0;
    if (!ignore_case) {
        for (size_t i = 0; i + ql <= hl; ++i)
            if (memcmp(hay + i, q, ql) == 0)
                return 1;
        return 0;
    }
    for (size_t i = 0; i + ql <= hl; ++i) {
        size_t k = 0;
        while (k < ql) {
            uint8_t a = hay[i + k], b = q[k];
            if (a >= 'A' && a <= 'Z') a = (uint8_t)(a + 32);
            if (b >= 'A' && b <= 'Z') b = (uint8_t)(b + 32);
            if (a != b)
                break;
            k++;
        }
        if (k == ql)
            return 1;
    }
    return 0;
}

static RexImportSlot *imp_alloc_slot(void)
{
    if (G.nimport_slots >= 262144)
        return NULL;
    if (G.nimport_slots == G.cap_import_slots) {
        size_t nc = G.cap_import_slots ? G.cap_import_slots * 2 : 128;
        if (nc > 262144) nc = 262144;
        RexImportSlot *next = realloc(G.import_slots, nc * sizeof *next);
        if (!next)
            return NULL;
        G.import_slots = next;
        G.cap_import_slots = nc;
    }
    RexImportSlot *s = &G.import_slots[G.nimport_slots++];
    memset(s, 0, sizeof *s);
    return s;
}

static void imp_add_slot(uint64_t va, uint64_t stub, uint64_t rva,
                         const uint8_t *name, size_t name_len,
                         const uint8_t *lib, size_t lib_len,
                         uint32_t ordinal, uint32_t hint,
                         int has_ordinal, int has_hint, uint8_t source)
{
    RexImportSlot *s = imp_alloc_slot();
    if (!s)
        return;
    s->va = va;
    s->has_va = va != 0;
    s->stub = stub;
    s->has_stub = stub != 0;
    s->rva = rva;
    s->name = name;
    s->name_len = name ? name_len : 0;
    s->library = lib;
    s->library_len = lib ? lib_len : 0;
    s->ordinal = ordinal;
    s->hint = hint;
    s->has_ordinal = (uint8_t)(has_ordinal != 0);
    s->has_hint = (uint8_t)(has_hint != 0);
    s->source = source;
}

static int imp_slot_cmp(const void *a, const void *b)
{
    const RexImportSlot *x = a, *y = b;
    if (x->va < y->va) return -1;
    if (x->va > y->va) return 1;
    size_t ml = x->name_len < y->name_len ? x->name_len : y->name_len;
    int c = ml ? memcmp(x->name, y->name, ml) : 0;
    if (c) return c;
    if (x->name_len < y->name_len) return -1;
    if (x->name_len > y->name_len) return 1;
    if (x->source < y->source) return -1;
    if (x->source > y->source) return 1;
    return 0;
}

static void imp_merge_into(RexImportSlot *dst, const RexImportSlot *src)
{
    if (!dst->name_len && src->name_len) {
        dst->name = src->name;
        dst->name_len = src->name_len;
    }
    if (!dst->library_len && src->library_len) {
        dst->library = src->library;
        dst->library_len = src->library_len;
    }
    if (!dst->has_stub && src->has_stub) {
        dst->stub = src->stub;
        dst->has_stub = 1;
    }
    if (!dst->has_va && src->has_va) {
        dst->va = src->va;
        dst->has_va = 1;
    }
    if (!dst->rva && src->rva)
        dst->rva = src->rva;
    if (!dst->has_ordinal && src->has_ordinal) {
        dst->ordinal = src->ordinal;
        dst->has_ordinal = 1;
    }
    if (!dst->has_hint && src->has_hint) {
        dst->hint = src->hint;
        dst->has_hint = 1;
    }
    /* Prefer a more specific bind/GOT source over dynsym-only. */
    if (dst->source == IMP_SRC_ELF_DYNSYM && src->source != IMP_SRC_ELF_DYNSYM)
        dst->source = src->source;
    if (dst->source == IMP_SRC_UNKNOWN && src->source != IMP_SRC_UNKNOWN)
        dst->source = src->source;
}

static void imp_finalize(void)
{
    if (G.nimport_slots > 1)
        qsort(G.import_slots, G.nimport_slots, sizeof *G.import_slots,
              imp_slot_cmp);
    size_t out = 0;
    for (size_t i = 0; i < G.nimport_slots; ++i) {
        RexImportSlot *cur = &G.import_slots[i];
        int merged = 0;
        if (out > 0) {
            RexImportSlot *prev = &G.import_slots[out - 1];
            int same_va = cur->va && prev->va && cur->va == prev->va;
            int same_name = imp_name_eq(prev->name, prev->name_len,
                                        cur->name, cur->name_len, 0);
            if (same_va && (same_name || !prev->name_len || !cur->name_len)) {
                imp_merge_into(prev, cur);
                merged = 1;
            } else if (!cur->va && !prev->va && same_name) {
                imp_merge_into(prev, cur);
                merged = 1;
            }
        }
        if (!merged) {
            if (out != i)
                G.import_slots[out] = *cur;
            out++;
        }
    }
    G.nimport_slots = out;
}

static void imp_build_pe(void)
{
    uint32_t dir_rva = 0, dir_sz = 0;
    if (pe_dir(PE_DIR_IMPORT, &dir_rva, &dir_sz)) {
        for (uint32_t di = 0; di < 2048; ++di) {
            uint64_t off = 0, avail = 0;
            if (!pe_rva_to_file(dir_rva + di * 20, &off, &avail) || avail < 20)
                break;
            const uint8_t *d = G.map + off;
            uint32_t oft = rex_rd32(d), name_rva = rex_rd32(d + 12);
            uint32_t ft = rex_rd32(d + 16);
            if (!oft && !name_rva && !ft)
                break;
            if (!ft)
                continue;
            const uint8_t *dll = NULL;
            size_t dll_len = 0;
            pe_cstr_rva(name_rva, &dll, &dll_len);
            uint32_t thunk_rva = oft ? oft : ft;
            size_t stride = G.arch == REX_ARCH_X86_32 ? 4 : 8;
            for (uint32_t ti = 0; ti < 65536; ++ti) {
                uint64_t toff = 0, tavail = 0;
                uint64_t tr = (uint64_t)thunk_rva + (uint64_t)ti * stride;
                if (tr > UINT32_MAX
                    || !pe_rva_to_file((uint32_t)tr, &toff, &tavail)
                    || tavail < stride)
                    break;
                uint64_t entry = stride == 4 ? rex_rd32(G.map + toff)
                                             : rex_rd64(G.map + toff);
                if (!entry)
                    break;
                int is_ord = stride == 4 ? (entry & (1ull << 31)) != 0
                                         : (entry & (1ull << 63)) != 0;
                const uint8_t *nm = NULL;
                size_t nl = 0;
                uint32_t hint = 0, ord = 0;
                if (is_ord) {
                    ord = (uint32_t)(entry & 0xffff);
                } else {
                    uint32_t nrva = (uint32_t)entry;
                    uint64_t noff = 0, navail = 0;
                    if (nrva <= UINT32_MAX - 2
                        && pe_rva_to_file(nrva, &noff, &navail)
                        && navail >= 3
                        && noff + 2 < G.size) {
                        hint = rex_rd16(G.map + noff);
                        str_at(G.map, G.size, noff + 2, &nm, &nl);
                        if (nl > 1024)
                            nl = 1024;
                    }
                }
                uint64_t rva = (uint64_t)ft + (uint64_t)ti * stride;
                if (rva > UINT32_MAX || G.pe_image_base > UINT64_MAX - rva)
                    continue;
                imp_add_slot(G.pe_image_base + rva, 0, rva, nm, nl,
                             dll, dll_len, ord, hint, is_ord, !is_ord && nm,
                             IMP_SRC_PE_IAT);
            }
        }
    }
    /* Delay-load IAT slots from data directory 13. */
    if (pe_dir(13, &dir_rva, &dir_sz)) {
        for (uint32_t di = 0; di < 1024; ++di) {
            uint64_t off = 0, avail = 0;
            if (!pe_rva_to_file(dir_rva + di * 32, &off, &avail) || avail < 32)
                break;
            const uint8_t *d = G.map + off;
            uint32_t attrs = rex_rd32(d), dll_rva = rex_rd32(d + 4);
            uint32_t iat_rva = rex_rd32(d + 12), int_rva = rex_rd32(d + 16);
            if (!attrs && !dll_rva && !iat_rva && !int_rva)
                break;
            if (!iat_rva || !int_rva)
                continue;
            const uint8_t *dll = NULL;
            size_t dll_len = 0;
            pe_cstr_rva(dll_rva, &dll, &dll_len);
            size_t stride = G.arch == REX_ARCH_X86_32 ? 4 : 8;
            for (uint32_t ti = 0; ti < 65536; ++ti) {
                uint64_t toff = 0, tavail = 0;
                uint64_t tr = (uint64_t)int_rva + (uint64_t)ti * stride;
                if (tr > UINT32_MAX
                    || !pe_rva_to_file((uint32_t)tr, &toff, &tavail)
                    || tavail < stride)
                    break;
                uint64_t entry = stride == 4 ? rex_rd32(G.map + toff)
                                             : rex_rd64(G.map + toff);
                if (!entry)
                    break;
                int is_ord = stride == 4 ? (entry & (1ull << 31)) != 0
                                         : (entry & (1ull << 63)) != 0;
                const uint8_t *nm = NULL;
                size_t nl = 0;
                uint32_t hint = 0, ord = 0;
                if (is_ord) {
                    ord = (uint32_t)(entry & 0xffff);
                } else {
                    uint32_t nrva = (uint32_t)entry;
                    uint64_t noff = 0, navail = 0;
                    if (nrva <= UINT32_MAX - 2
                        && pe_rva_to_file(nrva, &noff, &navail)
                        && navail >= 3 && noff + 2 < G.size) {
                        hint = rex_rd16(G.map + noff);
                        str_at(G.map, G.size, noff + 2, &nm, &nl);
                        if (nl > 1024)
                            nl = 1024;
                    }
                }
                uint64_t rva = (uint64_t)iat_rva + (uint64_t)ti * stride;
                if (rva > UINT32_MAX || G.pe_image_base > UINT64_MAX - rva)
                    continue;
                imp_add_slot(G.pe_image_base + rva, 0, rva, nm, nl,
                             dll, dll_len, ord, hint, is_ord, !is_ord && nm,
                             IMP_SRC_PE_DELAY);
            }
        }
    }
}

typedef struct {
    const uint8_t *p;
    size_t n;
} ImpName;

static int imp_name_cmp(const void *a, const void *b)
{
    const ImpName *x = a, *y = b;
    size_t ml = x->n < y->n ? x->n : y->n;
    int c = ml ? memcmp(x->p, y->p, ml) : 0;
    if (c) return c;
    if (x->n < y->n) return -1;
    if (x->n > y->n) return 1;
    return 0;
}

static const ImpName *imp_name_find(const ImpName *arr, size_t n,
                                    const uint8_t *name, size_t len)
{
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        const ImpName *m = &arr[mid];
        size_t ml = m->n < len ? m->n : len;
        int c = ml ? memcmp(m->p, name, ml) : 0;
        if (!c) c = m->n < len ? -1 : m->n > len ? 1 : 0;
        if (c < 0) lo = mid + 1; else hi = mid;
    }
    return lo < n && arr[lo].n == len && memcmp(arr[lo].p, name, len) == 0
        ? &arr[lo] : NULL;
}

static void imp_build_elf(void)
{
    load_plts();
    load_gots();
    ImpName *undef = NULL;
    size_t nundef = 0, capundef = 0;
    load_sections();
    if (G.sec_valid && G.secs) {
        uint32_t syment = elf_sym_entsize();
        for (size_t si = 0; si < G.shnum; ++si) {
            const RexSec *ss = &G.secs[si];
            if (ss->type != 11 || ss->entsize != syment
                || ss->off > G.size || ss->size > G.size - ss->off)
                continue;
            const RexSec *strsec = section_by_index(ss->link);
            if (!strsec || strsec->type != 3 || strsec->off > G.size
                || strsec->size > G.size - strsec->off)
                continue;
            uint64_t count = ss->size / syment;
            if (count > 65536) count = 65536;
            const uint8_t *tab = G.map + ss->off;
            const uint8_t *str = G.map + strsec->off;
            for (uint64_t i = 0; i < count; ++i) {
                const uint8_t *p = tab + i * syment;
                uint16_t shndx = rex_rd16(p + 6);
                uint8_t info = p[4];
                if (shndx != 0 || (info >> 4) == 0
                    || (info & 15) == 3 || (info & 15) == 4)
                    continue;
                const uint8_t *nm = NULL;
                size_t nl = 0;
                str_at(str, (size_t)strsec->size, rex_rd32(p), &nm, &nl);
                if (!nl || nl > 1024)
                    continue;
                if (nundef == capundef) {
                    size_t nc = capundef ? capundef * 2 : 128;
                    if (nc > 131072) break;
                    ImpName *next = realloc(undef, nc * sizeof *next);
                    if (!next) break;
                    undef = next;
                    capundef = nc;
                }
                undef[nundef++] = (ImpName){ nm, nl };
            }
        }
    }
    if (nundef > 1)
        qsort(undef, nundef, sizeof *undef, imp_name_cmp);
    for (size_t gi = 0; gi < G.ngots; ++gi) {
        const GotRel *gr = &G.gots[gi];
        if (!gr->got || !gr->name || !gr->name_len)
            continue;
        int is_plt = 0;
        for (size_t pi = 0; pi < G.nplts; ++pi)
            if (G.plts[pi].got == gr->got) { is_plt = 1; break; }
        if (!is_plt && !imp_name_find(undef, nundef, gr->name, gr->name_len))
            continue;
        imp_add_slot(gr->got, 0, 0, gr->name, gr->name_len, NULL, 0,
                     0, 0, 0, 0, IMP_SRC_ELF_GOT);
    }
    for (size_t pi = 0; pi < G.nplts; ++pi) {
        const RexPlt *pl = &G.plts[pi];
        if (!pl->name || !pl->name_len)
            continue;
        if (pl->got)
            imp_add_slot(pl->got, pl->stub, 0, pl->name, pl->name_len,
                         NULL, 0, 0, 0, 0, 0, IMP_SRC_ELF_PLT);
        else
            imp_add_slot(0, pl->stub, 0, pl->name, pl->name_len,
                         NULL, 0, 0, 0, 0, 0, IMP_SRC_ELF_PLT);
    }
    for (size_t ui = 0; ui < nundef; ++ui) {
        int seen = 0;
        for (size_t pi = 0; pi < G.nplts; ++pi) {
            if (imp_name_eq(G.plts[pi].name, G.plts[pi].name_len,
                            undef[ui].p, undef[ui].n, 0)) {
                seen = 1;
                break;
            }
        }
        if (!seen) {
            for (size_t gi = 0; gi < G.ngots && !seen; ++gi) {
                if (imp_name_eq(G.gots[gi].name, G.gots[gi].name_len,
                                undef[ui].p, undef[ui].n, 0))
                    seen = 1;
            }
        }
        if (!seen)
            imp_add_slot(0, 0, 0, undef[ui].p, undef[ui].n,
                         NULL, 0, 0, 0, 0, 0, IMP_SRC_ELF_DYNSYM);
    }
    free(undef);
}

typedef struct {
    uint64_t vmaddr, vmsize;
} ImpMachSeg;

static int imp_sleb(const uint8_t *p, size_t sz, size_t *pos, int64_t *out)
{
    uint64_t v = 0;
    unsigned shift = 0;
    uint8_t b = 0;
    for (int i = 0; i < 10; ++i) {
        if (*pos >= sz)
            return 0;
        b = p[(*pos)++];
        if (shift == 63 && (b & 0x7e))
            return 0;
        v |= (uint64_t)(b & 0x7f) << shift;
        shift += 7;
        if (!(b & 0x80)) {
            if (shift < 64 && (b & 0x40))
                v |= ~((1ull << shift) - 1);
            *out = (int64_t)v;
            return 1;
        }
    }
    return 0;
}

static void imp_macho_bind_stream(const uint8_t *stream, size_t size,
                                  const ImpMachSeg *segs, size_t nsegs,
                                  const uint8_t *const *dylibs,
                                  const size_t *dylib_lens, size_t ndylibs,
                                  int ptrsize, uint8_t source)
{
    size_t pos = 0;
    uint64_t ops = 0;
    int ordinal = 0, type = 0, flags = 0, segidx = -1;
    uint64_t segoff = 0;
    int64_t addend = 0;
    const uint8_t *sym = NULL;
    size_t symlen = 0;
    while (pos < size && ops++ < 65536) {
        uint8_t b = stream[pos++];
        uint8_t op = b & 0xf0u, imm = b & 0x0fu;
        if (op == 0x00) continue;
        if (op == 0x10) { ordinal = imm; continue; }
        if (op == 0x20) {
            uint64_t v = 0;
            size_t zpos = pos;
            if (!macho_uleb(stream, size, &zpos, &v)) break;
            ordinal = (int)v;
            pos = zpos;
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
            symlen = z - pos;
            if (symlen > 1024) symlen = 1024;
            sym = stream + pos;
            pos = z + 1;
            continue;
        }
        if (op == 0x50) { type = imm; continue; }
        if (op == 0x60) {
            size_t zpos = pos;
            if (!imp_sleb(stream, size, &zpos, &addend)) break;
            pos = zpos;
            continue;
        }
        if (op == 0x70) {
            uint64_t v = 0;
            size_t zpos = pos;
            if (!macho_uleb(stream, size, &zpos, &v)) break;
            pos = zpos;
            segidx = imm;
            segoff = v;
            continue;
        }
        if (op == 0x80) {
            uint64_t v = 0;
            size_t zpos = pos;
            if (!macho_uleb(stream, size, &zpos, &v)) break;
            pos = zpos;
            if (segoff <= UINT64_MAX - v)
                segoff += v;
            continue;
        }
        int do_bind = 0;
        uint64_t advance = (uint64_t)ptrsize;
        if (op == 0x90) {
            do_bind = 1;
        } else if (op == 0xa0) {
            uint64_t v = 0;
            size_t zpos = pos;
            if (!macho_uleb(stream, size, &zpos, &v)) break;
            pos = zpos;
            do_bind = 1;
            advance = v + (uint64_t)ptrsize;
        } else if (op == 0xb0) {
            do_bind = 1;
            advance = (uint64_t)imm * (uint64_t)ptrsize + (uint64_t)ptrsize;
        } else if (op == 0xc0) {
            uint64_t count = 0, skip = 0;
            size_t zpos = pos;
            if (!macho_uleb(stream, size, &zpos, &count)
                || !macho_uleb(stream, size, &zpos, &skip))
                break;
            pos = zpos;
            if (count > 4096) count = 4096;
            for (uint64_t i = 0; i < count; ++i) {
                uint64_t va = 0;
                if (segidx >= 0 && (size_t)segidx < nsegs
                    && segs[segidx].vmaddr <= UINT64_MAX - segoff)
                    va = segs[segidx].vmaddr + segoff;
                const uint8_t *nm = sym;
                size_t nl = symlen;
                if (nm && nl > 1 && nm[0] == '_') { nm++; nl--; }
                const uint8_t *lib = NULL;
                size_t lib_len = 0;
                if (ordinal > 0 && (size_t)ordinal <= ndylibs) {
                    lib = dylibs[ordinal - 1];
                    lib_len = dylib_lens[ordinal - 1];
                }
                if (va)
                    imp_add_slot(va, 0, 0, nm, nl, lib, lib_len, 0, 0,
                                 0, 0, source);
                segoff += skip + (uint64_t)ptrsize;
            }
            continue;
        } else {
            break;
        }
        if (do_bind) {
            uint64_t va = 0;
            if (segidx >= 0 && (size_t)segidx < nsegs
                && segs[segidx].vmaddr <= UINT64_MAX - segoff)
                va = segs[segidx].vmaddr + segoff;
            const uint8_t *nm = sym;
            size_t nl = symlen;
            if (nm && nl > 1 && nm[0] == '_') { nm++; nl--; }
            const uint8_t *lib = NULL;
            size_t lib_len = 0;
            if (ordinal > 0 && (size_t)ordinal <= ndylibs) {
                lib = dylibs[ordinal - 1];
                lib_len = dylib_lens[ordinal - 1];
            }
            if (va)
                imp_add_slot(va, 0, 0, nm, nl, lib, lib_len, 0, 0,
                             0, 0, source);
            if (segoff <= UINT64_MAX - advance)
                segoff += advance;
            continue;
        }
        break;
        (void)flags;
        (void)type;
        (void)addend;
    }
}

static void imp_build_macho(void)
{
    if (!G.map || G.size < 32)
        return;
    uint32_t ncmds = rex_rd32(G.map + 16);
    uint64_t end = 32ull + rex_rd32(G.map + 20);
    if (end > G.size)
        end = G.size;
    if (ncmds > 65536)
        ncmds = 65536;
    ImpMachSeg segs[64];
    size_t nsegs = 0;
    const uint8_t *dylibs[64];
    size_t dylib_lens[64];
    size_t ndylibs = 0;
    uint64_t bind_off = 0, bind_size = 0, weak_off = 0, weak_size = 0;
    uint64_t lazy_off = 0, lazy_size = 0;
    uint64_t symoff = 0, nsyms = 0, stroff = 0, strsize = 0;
    uint64_t pos = 32;
    for (uint32_t ci = 0; ci < ncmds && pos + 8 <= end; ++ci) {
        uint32_t cmd = rex_rd32(G.map + pos);
        uint32_t cmdsz = rex_rd32(G.map + pos + 4);
        if (cmdsz < 8 || pos + cmdsz > end)
            break;
        const uint8_t *cp = G.map + pos;
        if (cmd == 0x19 && cmdsz >= 72) {
            if (nsegs < 64) {
                segs[nsegs].vmaddr = rex_rd64(cp + 24);
                segs[nsegs].vmsize = rex_rd64(cp + 32);
                nsegs++;
            }
        } else if (cmd == 0x02 && cmdsz >= 24) {
            symoff = rex_rd32(cp + 8);
            nsyms = rex_rd32(cp + 12);
            stroff = rex_rd32(cp + 16);
            strsize = rex_rd32(cp + 20);
        } else if ((cmd == 0x22 || cmd == 0x80000022u) && cmdsz >= 48) {
            bind_off = rex_rd32(cp + 16);
            bind_size = rex_rd32(cp + 20);
            weak_off = rex_rd32(cp + 24);
            weak_size = rex_rd32(cp + 28);
            lazy_off = rex_rd32(cp + 32);
            lazy_size = rex_rd32(cp + 36);
        } else if ((cmd == 0x0c || cmd == 0x0d || cmd == 0x18 || cmd == 0x1f
                    || cmd == 0x20
                    || (cmd & 0x7fffffffu) == 0x18
                    || (cmd & 0x7fffffffu) == 0x1f
                    || (cmd & 0x7fffffffu) == 0x0c
                    || (cmd & 0x7fffffffu) == 0x0d)
                   && cmdsz >= 24) {
            uint32_t nameoff = rex_rd32(cp + 8);
            if (nameoff >= 24 && nameoff < cmdsz) {
                size_t maxl = cmdsz - nameoff;
                size_t nl = 0;
                while (nl < maxl && cp[nameoff + nl]) nl++;
                if (nl && ndylibs < 64) {
                    dylibs[ndylibs] = cp + nameoff;
                    dylib_lens[ndylibs] = nl;
                    ndylibs++;
                }
            }
        }
        pos += cmdsz;
    }
    int ptrsize = G.arch == REX_ARCH_X86_32 ? 4 : 8;
    if (bind_size && bind_off <= G.size && bind_size <= G.size - bind_off)
        imp_macho_bind_stream(G.map + bind_off, (size_t)bind_size, segs, nsegs,
                              dylibs, dylib_lens, ndylibs, ptrsize,
                              IMP_SRC_MACHO_BIND);
    if (lazy_size && lazy_off <= G.size && lazy_size <= G.size - lazy_off)
        imp_macho_bind_stream(G.map + lazy_off, (size_t)lazy_size, segs, nsegs,
                              dylibs, dylib_lens, ndylibs, ptrsize,
                              IMP_SRC_MACHO_LAZY_BIND);
    if (weak_size && weak_off <= G.size && weak_size <= G.size - weak_off)
        imp_macho_bind_stream(G.map + weak_off, (size_t)weak_size, segs, nsegs,
                              dylibs, dylib_lens, ndylibs, ptrsize,
                              IMP_SRC_MACHO_WEAK_BIND);
    for (size_t gi = 0; gi < G.ngots; ++gi) {
        const GotRel *gr = &G.gots[gi];
        if (!gr->got || !gr->name || !gr->name_len)
            continue;
        imp_add_slot(gr->got, 0, 0, gr->name, gr->name_len, NULL, 0,
                     0, 0, 0, 0, IMP_SRC_MACHO_GOT);
    }
    for (size_t pi = 0; pi < G.nplts; ++pi) {
        const RexPlt *pl = &G.plts[pi];
        if (!pl->name || !pl->name_len)
            continue;
        if (pl->got)
            imp_add_slot(pl->got, pl->stub, 0, pl->name, pl->name_len,
                         NULL, 0, 0, 0, 0, 0, IMP_SRC_MACHO_STUB);
        else
            imp_add_slot(0, pl->stub, 0, pl->name, pl->name_len,
                         NULL, 0, 0, 0, 0, 0, IMP_SRC_MACHO_STUB);
    }
    /* Undefined symbols in object files have no dyld bind stream yet. */
    if (symoff && nsyms && nsyms <= 1000000 && symoff <= G.size
        && nsyms * 16 <= G.size - symoff && stroff <= G.size
        && strsize <= G.size - stroff) {
        const uint8_t *stab = G.map + symoff;
        const uint8_t *strtab = G.map + stroff;
        for (uint64_t i = 0; i < nsyms; ++i) {
            const uint8_t *np = stab + i * 16;
            uint32_t strx = rex_rd32(np);
            uint8_t ntype = np[4];
            if (strx >= strsize || (ntype & 0x0e) != 0 || !(ntype & 1))
                continue;
            if (rex_rd64(np + 8) != 0)
                continue;
            const uint8_t *raw = strtab + strx;
            size_t maxl = (size_t)(strsize - strx);
            size_t nl = 0;
            while (nl < maxl && raw[nl] && nl < 1024) nl++;
            if (!nl)
                continue;
            const uint8_t *nm = macho_strip_underscore(raw, &nl);
            int seen = 0;
            for (size_t ii = 0; ii < G.nimport_slots; ++ii) {
                if (imp_name_eq(G.import_slots[ii].name,
                                G.import_slots[ii].name_len, nm, nl, 0)) {
                    seen = 1;
                    break;
                }
            }
            if (!seen)
                imp_add_slot(0, 0, 0, nm, nl, NULL, 0, 0, 0, 0, 0,
                             IMP_SRC_MACHO_BIND);
        }
    }
    (void)dylibs;
}

static void ensure_imports_loaded(void)
{
    if (G.import_slots_loaded)
        return;
    G.import_slots_loaded = 1;
    load_sections();
    load_plts();
    load_gots();
    if (G.image_format == IMAGE_FMT_PE)
        imp_build_pe();
    else if (G.image_format == IMAGE_FMT_MACHO)
        imp_build_macho();
    else
        imp_build_elf();
    imp_finalize();
}

static const RexImportSlot *import_find_slot(uint64_t va)
{
    if (!va)
        return NULL;
    ensure_imports_loaded();
    size_t lo = 0, hi = G.nimport_slots;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (G.import_slots[mid].va < va) lo = mid + 1; else hi = mid;
    }
    if (lo < G.nimport_slots && G.import_slots[lo].va == va)
        return &G.import_slots[lo];
    return NULL;
}

static const RexImportSlot *import_find_stub(uint64_t stub)
{
    if (!stub)
        return NULL;
    ensure_imports_loaded();
    load_plts();
    const RexPlt *pl = NULL;
    size_t lo = 0, hi = G.nplts;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (G.plts[mid].stub < stub) lo = mid + 1; else hi = mid;
    }
    if (lo < G.nplts && G.plts[lo].stub == stub)
        pl = &G.plts[lo];
    if (!pl)
        return NULL;
    if (pl->got) {
        const RexImportSlot *s = import_find_slot(pl->got);
        if (s)
            return s;
    }
    for (size_t i = 0; i < G.nimport_slots; ++i) {
        const RexImportSlot *s = &G.import_slots[i];
        if (s->has_stub && s->stub == stub)
            return s;
    }
    for (size_t i = 0; i < G.nimport_slots; ++i) {
        const RexImportSlot *s = &G.import_slots[i];
        if (imp_name_eq(s->name, s->name_len, pl->name, pl->name_len, 0))
            return s;
    }
    return NULL;
}

static const RexImportSlot *import_find_name_exact(const uint8_t *name,
                                                    size_t len,
                                                    int ignore_case)
{
    if (!name || !len)
        return NULL;
    ensure_imports_loaded();
    const RexImportSlot *fallback = NULL;
    for (size_t i = 0; i < G.nimport_slots; ++i) {
        const RexImportSlot *s = &G.import_slots[i];
        if (s->name_len != len)
            continue;
        if (imp_name_eq(s->name, s->name_len, name, len, ignore_case)) {
            if (s->has_va)
                return s;
            if (!fallback)
                fallback = s;
        }
    }
    return fallback;
}

static const RexImportSlot *import_find_name_substr(const uint8_t *name,
                                                     size_t len,
                                                     int ignore_case)
{
    if (!name || !len)
        return NULL;
    ensure_imports_loaded();
    for (size_t i = 0; i < G.nimport_slots; ++i) {
        const RexImportSlot *s = &G.import_slots[i];
        if (s->name && s->name_len
            && imp_name_contains(s->name, s->name_len, name, len, ignore_case))
            return s;
    }
    return NULL;
}

static const char *imp_source_name(uint8_t source)
{
    switch (source) {
    case IMP_SRC_PE_IAT: return "pe_iat";
    case IMP_SRC_PE_DELAY: return "pe_delay_import";
    case IMP_SRC_ELF_GOT: return "elf_got";
    case IMP_SRC_ELF_PLT: return "elf_plt";
    case IMP_SRC_ELF_DYNSYM: return "elf_dynsym";
    case IMP_SRC_MACHO_BIND: return "macho_bind";
    case IMP_SRC_MACHO_LAZY_BIND: return "macho_lazy_bind";
    case IMP_SRC_MACHO_WEAK_BIND: return "macho_weak_bind";
    case IMP_SRC_MACHO_GOT: return "macho_got";
    case IMP_SRC_MACHO_STUB: return "macho_stub";
    default: return "import";
    }
}

static void imp_emit_import_fields(Buf *out, const RexImportSlot *s, int *f)
{
    if (!s)
        return;
    if (s->name && s->name_len)
        buf_str_field(out, "name", s->name, s->name_len, f);
    if (s->library && s->library_len)
        buf_str_field(out, "library", s->library, s->library_len, f);
    if (s->has_ordinal)
        buf_dec_field(out, "ordinal", s->ordinal, f);
    if (s->has_hint)
        buf_dec_field(out, "hint", s->hint, f);
    if (s->rva)
        buf_hex_field(out, "rva", s->rva, f);
    if (s->has_stub)
        buf_hex_field(out, "stub", s->stub, f);
}
