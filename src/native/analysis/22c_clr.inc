/* .NET / CLR metadata reader: COR20 header, metadata streams, #~ tables,
   assembly/type/method/field/PInvoke inventory and IL method body access.
   Bounded, read-only and allocation-light (works directly on the mmap). */

#define CLR_MAX_ROWS 4000000u
#define CLR_MAX_TYPEDEFS 1000000u

typedef struct {
    uint32_t off, size;
    char name[32];
} ClrStream;

typedef struct {
    PeMeta pe;
    int have_pe;
    uint16_t hdr_major, hdr_minor;
    uint32_t hdr_flags, entry_token;
    uint32_t metadata_rva, metadata_size;
    uint32_t resources_rva, resources_size;
    uint32_t strongname_rva, strongname_size;
    uint32_t vtable_fixups_rva, vtable_fixups_size;
    uint32_t managed_native_rva, managed_native_size;
    const uint8_t *md;
    size_t md_len;
    char version[64];
    int version_set;
    uint16_t md_major, md_minor;
    uint16_t md_flags;
    ClrStream streams[64];
    size_t nstreams;
    int tables_ok;
    int compressed_tables;
    uint64_t valid_mask;
    uint64_t sorted_mask;
    uint8_t heap_sizes;
    uint32_t rows[64];
    size_t idx[64];
    size_t coded_typedeforref;
    size_t coded_hasconstant;
    size_t coded_hascustomattr;
    size_t coded_hasfieldmarshal;
    size_t coded_hasdeclsecurity;
    size_t coded_memberrefparent;
    size_t coded_hassemantics;
    size_t coded_methoddeforref;
    size_t coded_memberforwarded;
    size_t coded_implementation;
    size_t coded_customattributetype;
    size_t coded_resolutionscope;
    size_t coded_typeormethoddef;
    size_t row_size[64];
    size_t row_off[64];
    const uint8_t *tables;
    size_t tables_len;
    const uint8_t *strings;
    size_t strings_len;
    const uint8_t *us;
    size_t us_len;
    const uint8_t *guid;
    size_t guid_len;
    const uint8_t *blob;
    size_t blob_len;
    size_t sz_str, sz_guid, sz_blob;
} ClrMeta;

static const char *const clr_table_names[45] = {
    "Module", "TypeRef", "TypeDef", "FieldPtr", "Field", "MethodPtr",
    "MethodDef", "ParamPtr", "Param", "InterfaceImpl", "MemberRef",
    "Constant", "CustomAttribute", "FieldMarshal", "DeclSecurity",
    "ClassLayout", "FieldLayout", "StandAloneSig", "EventMap", "EventPtr",
    "Event", "PropertyMap", "PropertyPtr", "Property", "MethodSemantics",
    "MethodImpl", "ModuleRef", "TypeSpec", "ImplMap", "FieldRVA", "ENCLog",
    "ENCMap", "Assembly", "AssemblyProcessor", "AssemblyOS", "AssemblyRef",
    "AssemblyRefProcessor", "AssemblyRefOS", "File", "ExportedType",
    "ManifestResource", "NestedClass", "GenericParam", "MethodSpec",
    "GenericParamConstraint"
};

static int clr_coded_size(const ClrMeta *c, int tagbits,
                          const uint32_t *tabs, size_t n)
{
    uint32_t max = 0;
    for (size_t i = 0; i < n; ++i) {
        uint32_t t = tabs[i];
        if (t < 64 && c->rows[t] > max) max = c->rows[t];
    }
    uint32_t lim = 1u << (16u - (uint32_t)tagbits);
    return max < lim ? 2 : 4;
}

static int clr_row_size_for(const ClrMeta *c, int t, size_t *out)
{
    size_t strs = c->sz_str, blob = c->sz_blob, guid = c->sz_guid;
    size_t cod_typeref = c->coded_typedeforref;
    size_t cod_const = c->coded_hasconstant;
    size_t cod_ca = c->coded_hascustomattr;
    size_t cod_fm = c->coded_hasfieldmarshal;
    size_t cod_ds = c->coded_hasdeclsecurity;
    size_t cod_mrp = c->coded_memberrefparent;
    size_t cod_sem = c->coded_hassemantics;
    size_t cod_mdr = c->coded_methoddeforref;
    size_t cod_mf = c->coded_memberforwarded;
    size_t cod_impl = c->coded_implementation;
    size_t cod_cat = c->coded_customattributetype;
    size_t cod_rs = c->coded_resolutionscope;
    size_t cod_tmd = c->coded_typeormethoddef;
    size_t idx_td = (size_t)c->idx[2], idx_md = (size_t)c->idx[6];
    size_t idx_field = (size_t)c->idx[4], idx_param = (size_t)c->idx[8];
    size_t idx_event = (size_t)c->idx[20], idx_prop = (size_t)c->idx[23];
    size_t idx_aref = (size_t)c->idx[35], idx_gp = (size_t)c->idx[42];
    switch (t) {
    case 0: strs = 2 + strs + 3 * guid; break;
    case 1: strs = cod_rs + 2 * strs; break;
    case 2: strs = 4 + 2 * strs + cod_typeref + idx_field + idx_md; break;
    case 3: strs = idx_field; break;
    case 4: strs = 2 + strs + blob; break;
    case 5: strs = idx_md; break;
    case 6: strs = 4 + 2 + 2 + strs + blob + idx_param; break;
    case 7: strs = idx_param; break;
    case 8: strs = 4 + strs; break;
    case 9: strs = idx_td + cod_typeref; break;
    case 10: strs = cod_mrp + strs + blob; break;
    case 11: strs = 2 + cod_const + blob; break;
    case 12: strs = cod_ca + cod_cat + blob; break;
    case 13: strs = cod_fm + blob; break;
    case 14: strs = 2 + cod_ds + blob; break;
    case 15: strs = 2 + 4 + idx_td; break;
    case 16: strs = 4 + idx_field; break;
    case 17: strs = blob; break;
    case 18: strs = idx_td + idx_event; break;
    case 19: strs = idx_event; break;
    case 20: strs = 2 + strs + cod_typeref; break;
    case 21: strs = idx_td + idx_prop; break;
    case 22: strs = idx_prop; break;
    case 23: strs = 2 + strs + blob; break;
    case 24: strs = 2 + idx_md + cod_sem; break;
    case 25: strs = idx_td + 2 * cod_mdr; break;
    case 26: strs = strs; break;
    case 27: strs = blob; break;
    case 28: strs = 2 + cod_mf + strs + (size_t)c->idx[26]; break;
    case 29: strs = 4 + idx_field; break;
    case 30: strs = 8; break;
    case 31: strs = 4; break;
    case 32: strs = 16 + blob + 2 * strs; break;
    case 33: strs = 4; break;
    case 34: strs = 12; break;
    case 35: strs = 12 + 2 * blob + 2 * strs; break;
    case 36: strs = 4 + idx_aref; break;
    case 37: strs = 12 + idx_aref; break;
    case 38: strs = 4 + strs + blob; break;
    case 39: strs = 8 + 2 * strs + cod_impl; break;
    case 40: strs = 8 + strs + cod_impl; break;
    case 41: strs = 2 * idx_td; break;
    case 42: strs = 4 + cod_tmd + strs; break;
    case 43: strs = cod_mdr + blob; break;
    case 44: strs = idx_gp + cod_typeref; break;
    default: return 0;
    }
    *out = strs;
    return 1;
}

static inline uint32_t clr_ri(const uint8_t *p, size_t sz)
{
    return sz == 2 ? (uint32_t)rex_rd16(p) : rex_rd32(p);
}

static int clr_parse(const PeMeta *pm, ClrMeta *c)
{
    memset(c, 0, sizeof *c);
    c->pe = *pm;
    c->have_pe = 1;
    if (pm->ndirs <= 14 || !pm->dirs[14][0] || !pm->dirs[14][1])
        return 0;
    uint64_t hoff = 0, havail = 0;
    if (!pe_rva_to_offset_local(pm->map, pm->sz, pm->secoff, pm->nsecs,
                                pm->dirs[14][0], &hoff, &havail)
        || havail < 72)
        return 0;
    const uint8_t *h = pm->map + hoff;
    uint32_t cb = rex_rd32(h);
    if (cb < 72) return 0;
    c->hdr_major = rex_rd16(h + 4);
    c->hdr_minor = rex_rd16(h + 6);
    c->metadata_rva = rex_rd32(h + 8);
    c->metadata_size = rex_rd32(h + 12);
    c->hdr_flags = rex_rd32(h + 16);
    c->entry_token = rex_rd32(h + 20);
    c->resources_rva = rex_rd32(h + 24);
    c->resources_size = rex_rd32(h + 28);
    c->strongname_rva = rex_rd32(h + 32);
    c->strongname_size = rex_rd32(h + 36);
    c->vtable_fixups_rva = rex_rd32(h + 48);
    c->vtable_fixups_size = rex_rd32(h + 52);
    c->managed_native_rva = rex_rd32(h + 64);
    c->managed_native_size = rex_rd32(h + 68);
    if (!c->metadata_rva || c->metadata_size < 20)
        return 0;
    uint64_t moff = 0, mavail = 0;
    if (!pe_rva_to_offset_local(pm->map, pm->sz, pm->secoff, pm->nsecs,
                                c->metadata_rva, &moff, &mavail)
        || mavail < 20)
        return 0;
    size_t mlen = c->metadata_size;
    if (mlen > mavail) mlen = (size_t)mavail;
    c->md = pm->map + moff;
    c->md_len = mlen;
    const uint8_t *md = c->md;
    if (rex_rd32(md) != 0x424a5342u)
        return 0;
    c->md_major = rex_rd16(md + 4);
    c->md_minor = rex_rd16(md + 6);
    uint32_t vlen = rex_rd32(md + 12);
    if (vlen > 256 || 16 + (uint64_t)vlen > mlen)
        return 0;
    size_t vn = 0;
    while (vn < vlen && vn < 63 && md[16 + vn]) {
        c->version[vn] = (char)md[16 + vn];
        vn++;
    }
    c->version[vn] = 0;
    c->version_set = vn > 0;
    size_t pos = (16 + (size_t)vlen + 3) & ~(size_t)3;
    if (pos + 4 > mlen) return 0;
    c->md_flags = rex_rd16(md + pos);
    uint16_t nstreams = rex_rd16(md + pos + 2);
    pos += 4;
    size_t ns = 0;
    for (uint16_t i = 0; i < nstreams; ++i) {
        if (pos + 8 > mlen) return 0;
        uint32_t soff = rex_rd32(md + pos);
        uint32_t ssize = rex_rd32(md + pos + 4);
        size_t np = pos + 8;
        size_t nl = 0;
        while (np + nl < mlen && nl < 31 && md[np + nl]) nl++;
        if (np + nl >= mlen) return 0;
        size_t next = (np + nl + 1 + 3) & ~(size_t)3;
        if (next > mlen) return 0;
        if ((uint64_t)soff + ssize > mlen) return 0;
        if (ns < 64) {
            ClrStream *st = &c->streams[ns];
            st->off = soff;
            st->size = ssize;
            size_t cp = nl < sizeof st->name - 1 ? nl : sizeof st->name - 1;
            memcpy(st->name, md + np, cp);
            st->name[cp] = 0;
            ns++;
        }
        pos = next;
    }
    c->nstreams = ns;
    const ClrStream *st_tables = NULL, *st_str = NULL, *st_us = NULL;
    const ClrStream *st_guid = NULL, *st_blob = NULL;
    for (size_t i = 0; i < ns; ++i) {
        const ClrStream *st = &c->streams[i];
        if (!strcmp(st->name, "#~")) st_tables = st;
        else if (!strcmp(st->name, "#-") && !st_tables) st_tables = st;
        else if (!strcmp(st->name, "#Strings")) st_str = st;
        else if (!strcmp(st->name, "#US")) st_us = st;
        else if (!strcmp(st->name, "#GUID")) st_guid = st;
        else if (!strcmp(st->name, "#Blob")) st_blob = st;
    }
    if (st_str) { c->strings = md + st_str->off; c->strings_len = st_str->size; }
    if (st_us) { c->us = md + st_us->off; c->us_len = st_us->size; }
    if (st_guid) { c->guid = md + st_guid->off; c->guid_len = st_guid->size; }
    if (st_blob) { c->blob = md + st_blob->off; c->blob_len = st_blob->size; }
    if (!st_tables || st_tables->size < 24)
        return 1;
    const uint8_t *t = md + st_tables->off;
    size_t tlen = st_tables->size;
    c->heap_sizes = t[6];
    c->valid_mask = rex_rd64(t + 8);
    c->sorted_mask = rex_rd64(t + 16);
    for (int i = 45; i < 64; ++i)
        if (c->valid_mask & (1ull << i))
            return 1;
    size_t tp = 24;
    for (int i = 0; i < 45; ++i) {
        if (!(c->valid_mask & (1ull << i))) continue;
        if (tp + 4 > tlen) return 1;
        uint32_t r = rex_rd32(t + tp);
        tp += 4;
        if (r > CLR_MAX_ROWS) return 1;
        c->rows[i] = r;
    }
    for (int i = 0; i < 45; ++i)
        c->idx[i] = c->rows[i] < 65536 ? 2 : 4;
    static const uint32_t clr_td_tabs[] = { 2, 1, 27 };
    static const uint32_t clr_hc_tabs[] = { 4, 8, 23 };
    static const uint32_t clr_ca_tabs[] = {
        6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35,
        38, 39, 40, 42, 44, 43
    };
    static const uint32_t clr_fm_tabs[] = { 4, 8 };
    static const uint32_t clr_ds_tabs[] = { 2, 6, 32 };
    static const uint32_t clr_mrp_tabs[] = { 2, 1, 26, 6, 27 };
    static const uint32_t clr_sem_tabs[] = { 20, 23 };
    static const uint32_t clr_mdr_tabs[] = { 6, 10 };
    static const uint32_t clr_mf_tabs[] = { 4, 6 };
    static const uint32_t clr_impl_tabs[] = { 38, 35, 39 };
    static const uint32_t clr_cat_tabs[] = { 6, 10 };
    static const uint32_t clr_rs_tabs[] = { 0, 26, 35, 1 };
    static const uint32_t clr_tmd_tabs[] = { 2, 6 };
    c->coded_typedeforref = (size_t)clr_coded_size(c, 2, clr_td_tabs, 3);
    c->coded_hasconstant = (size_t)clr_coded_size(c, 2, clr_hc_tabs, 3);
    c->coded_hascustomattr = (size_t)clr_coded_size(c, 5, clr_ca_tabs,
                                                    sizeof clr_ca_tabs / sizeof clr_ca_tabs[0]);
    c->coded_hasfieldmarshal = (size_t)clr_coded_size(c, 1, clr_fm_tabs, 2);
    c->coded_hasdeclsecurity = (size_t)clr_coded_size(c, 2, clr_ds_tabs, 3);
    c->coded_memberrefparent = (size_t)clr_coded_size(c, 3, clr_mrp_tabs, 5);
    c->coded_hassemantics = (size_t)clr_coded_size(c, 1, clr_sem_tabs, 2);
    c->coded_methoddeforref = (size_t)clr_coded_size(c, 1, clr_mdr_tabs, 2);
    c->coded_memberforwarded = (size_t)clr_coded_size(c, 1, clr_mf_tabs, 2);
    c->coded_implementation = (size_t)clr_coded_size(c, 2, clr_impl_tabs, 3);
    c->coded_customattributetype = (size_t)clr_coded_size(c, 3, clr_cat_tabs, 2);
    c->coded_resolutionscope = (size_t)clr_coded_size(c, 2, clr_rs_tabs, 4);
    c->coded_typeormethoddef = (size_t)clr_coded_size(c, 1, clr_tmd_tabs, 2);
    c->sz_str = (c->heap_sizes & 1) ? 4 : 2;
    c->sz_guid = (c->heap_sizes & 2) ? 4 : 2;
    c->sz_blob = (c->heap_sizes & 4) ? 4 : 2;
    size_t off = tp;
    for (int i = 0; i < 45; ++i) {
        if (!(c->valid_mask & (1ull << i)) || !c->rows[i]) {
            c->row_size[i] = 0;
            c->row_off[i] = off;
            continue;
        }
        size_t rs = 0;
        if (!clr_row_size_for(c, i, &rs) || rs == 0)
            return 1;
        if ((uint64_t)c->rows[i] * rs > tlen - off)
            return 1;
        c->row_size[i] = rs;
        c->row_off[i] = off;
        off += (size_t)c->rows[i] * rs;
    }
    c->tables = t;
    c->tables_len = tlen;
    c->tables_ok = 1;
    c->compressed_tables = !strcmp(st_tables->name, "#~");
    return 1;
}

static const uint8_t *clr_row(const ClrMeta *c, int t, uint32_t row)
{
    if (!c || !c->tables_ok || t < 0 || t >= 45 || row == 0 || row > c->rows[t])
        return NULL;
    size_t rs = c->row_size[t];
    if (!rs) return NULL;
    uint64_t off = (uint64_t)c->row_off[t] + (uint64_t)(row - 1) * rs;
    if (off + rs > c->tables_len) return NULL;
    return c->tables + off;
}

static void clr_get_str(const ClrMeta *c, uint32_t idx,
                        const uint8_t **s, size_t *n)
{
    *s = (const uint8_t *)"";
    *n = 0;
    if (!c->strings || idx >= c->strings_len) return;
    const uint8_t *p = c->strings + idx;
    size_t rem = c->strings_len - idx;
    size_t l = 0;
    while (l < rem && p[l]) l++;
    *s = p;
    *n = l;
}

static int clr_cu(const uint8_t *p, size_t n, size_t *pos, uint32_t *out)
{
    if (*pos >= n) return 0;
    uint8_t b = p[(*pos)++];
    if ((b & 0x80) == 0) {
        *out = b;
        return 1;
    }
    if ((b & 0xc0) == 0x80) {
        if (*pos >= n) return 0;
        *out = ((uint32_t)(b & 0x3f) << 8) | p[(*pos)++];
        return 1;
    }
    if ((b & 0xe0) == 0xc0) {
        if (*pos + 3 > n) return 0;
        *out = ((uint32_t)(b & 0x1f) << 24) | ((uint32_t)p[*pos] << 16)
             | ((uint32_t)p[*pos + 1] << 8) | p[*pos + 2];
        *pos += 3;
        return 1;
    }
    return 0;
}

static int clr_get_blob(const ClrMeta *c, uint32_t idx,
                        const uint8_t **p, size_t *n)
{
    *p = (const uint8_t *)"";
    *n = 0;
    if (!c->blob || idx >= c->blob_len) return 0;
    size_t pos = idx, start = idx;
    uint32_t len = 0;
    if (!clr_cu(c->blob, c->blob_len, &pos, &len)) return 0;
    if (len > c->blob_len - pos) return 0;
    *p = c->blob + pos;
    *n = len;
    (void)start;
    return 1;
}

static void clr_td_parts(const ClrMeta *c, uint32_t row,
                         uint32_t *flags, const uint8_t **ns, size_t *nsl,
                         const uint8_t **nm, size_t *nml,
                         uint32_t *extends, uint32_t *fstart_in,
                         uint32_t *mstart_in)
{
    const uint8_t *r = clr_row(c, 2, row);
    if (!r) {
        if (flags) *flags = 0;
        if (ns) { *ns = (const uint8_t *)""; *nsl = 0; }
        if (nm) { *nm = (const uint8_t *)""; *nml = 0; }
        if (extends) *extends = 0;
        if (fstart_in) *fstart_in = 0;
        if (mstart_in) *mstart_in = 0;
        return;
    }
    size_t p = 0;
    uint32_t fl = rex_rd32(r + p); p += 4;
    uint32_t ni = clr_ri(r + p, c->sz_str); p += c->sz_str;
    uint32_t nsi = clr_ri(r + p, c->sz_str); p += c->sz_str;
    uint32_t ext = clr_ri(r + p, c->coded_typedeforref);
    p += c->coded_typedeforref;
    uint32_t fstart = clr_ri(r + p, c->idx[4]); p += c->idx[4];
    uint32_t mstart = clr_ri(r + p, c->idx[6]);
    if (flags) *flags = fl;
    if (ns) clr_get_str(c, nsi, ns, nsl);
    if (nm) clr_get_str(c, ni, nm, nml);
    if (extends) *extends = ext;
    if (fstart_in) *fstart_in = fstart;
    if (mstart_in) *mstart_in = mstart;
}

static void clr_tr_parts(const ClrMeta *c, uint32_t row,
                         uint32_t *scope, const uint8_t **ns, size_t *nsl,
                         const uint8_t **nm, size_t *nml)
{
    const uint8_t *r = clr_row(c, 1, row);
    if (!r) {
        if (scope) *scope = 0;
        if (ns) { *ns = (const uint8_t *)""; *nsl = 0; }
        if (nm) { *nm = (const uint8_t *)""; *nml = 0; }
        return;
    }
    size_t p = 0;
    uint32_t sc = clr_ri(r + p, c->coded_resolutionscope);
    p += c->coded_resolutionscope;
    uint32_t ni = clr_ri(r + p, c->sz_str); p += c->sz_str;
    uint32_t nsi = clr_ri(r + p, c->sz_str);
    if (scope) *scope = sc;
    if (ns) clr_get_str(c, nsi, ns, nsl);
    if (nm) clr_get_str(c, ni, nm, nml);
}

static void clr_append_td_name(const ClrMeta *c, uint32_t row, Buf *o)
{
    uint32_t fl = 0, ext = 0;
    const uint8_t *ns = NULL, *nm = NULL;
    size_t nsl = 0, nml = 0;
    clr_td_parts(c, row, &fl, &ns, &nsl, &nm, &nml, &ext, NULL, NULL);
    if (nsl) {
        buf_put(o, ns, nsl);
        buf_ch(o, '.');
    }
    if (nml) buf_put(o, nm, nml);
    else buf_ch(o, '?');
}

static void clr_append_tr_name(const ClrMeta *c, uint32_t row, Buf *o)
{
    uint32_t sc = 0;
    const uint8_t *ns = NULL, *nm = NULL;
    size_t nsl = 0, nml = 0;
    clr_tr_parts(c, row, &sc, &ns, &nsl, &nm, &nml);
    if (nsl) {
        buf_put(o, ns, nsl);
        buf_ch(o, '.');
    }
    if (nml) buf_put(o, nm, nml);
    else buf_ch(o, '?');
}

static int clr_resolve_typedeforref(const ClrMeta *c, uint32_t coded, Buf *o)
{
    uint32_t tag = coded & 3u;
    uint32_t row = coded >> 2;
    if (!coded) { buf_lit(o, "Object"); return 1; }
    if (tag == 0 && row && row <= c->rows[2]) {
        clr_append_td_name(c, row, o);
        return 1;
    }
    if (tag == 1 && row && row <= c->rows[1]) {
        clr_append_tr_name(c, row, o);
        return 1;
    }
    if (tag == 2 && row && row <= c->rows[27]) {
        char tmp[32];
        snprintf(tmp, sizeof tmp, "<TypeSpec#%u>", row);
        buf_lit(o, tmp);
        return 1;
    }
    return 0;
}

static void clr_utf16_to_utf8(const uint8_t *p, size_t units, Buf *o)
{
    for (size_t i = 0; i < units; ++i) {
        uint32_t u = rex_rd16(p + i * 2);
        if (u >= 0xd800 && u <= 0xdbff && i + 1 < units) {
            uint32_t lo = rex_rd16(p + (i + 1) * 2);
            if (lo >= 0xdc00 && lo <= 0xdfff) {
                u = 0x10000 + ((u - 0xd800) << 10) + (lo - 0xdc00);
                i++;
            } else u = '?';
        } else if (u >= 0xd800 && u <= 0xdfff) {
            u = '?';
        }
        if (u < 0x80) buf_ch(o, (char)u);
        else if (u < 0x800) {
            buf_ch(o, (char)(0xc0 | (u >> 6)));
            buf_ch(o, (char)(0x80 | (u & 63)));
        } else if (u < 0x10000) {
            buf_ch(o, (char)(0xe0 | (u >> 12)));
            buf_ch(o, (char)(0x80 | ((u >> 6) & 63)));
            buf_ch(o, (char)(0x80 | (u & 63)));
        } else {
            buf_ch(o, (char)(0xf0 | (u >> 18)));
            buf_ch(o, (char)(0x80 | ((u >> 12) & 63)));
            buf_ch(o, (char)(0x80 | ((u >> 6) & 63)));
            buf_ch(o, (char)(0x80 | (u & 63)));
        }
    }
}

static int clr_user_string(const ClrMeta *c, uint32_t token,
                           const uint8_t **p, size_t *len)
{
    *p = (const uint8_t *)"";
    *len = 0;
    if ((token >> 24) != 0x70 || !c->us) return 0;
    uint32_t off = token & 0xffffffu;
    if (off >= c->us_len) return 0;
    size_t pos = off;
    uint32_t blen = 0;
    if (!clr_cu(c->us, c->us_len, &pos, &blen)) return 0;
    if (blen < 1 || blen > c->us_len - pos) return 0;
    /* Last byte is a flag/terminal byte; payload is UTF-16LE code units. */
    size_t bytes = blen - 1;
    *p = c->us + pos;
    *len = bytes;
    return 1;
}

static int clr_sig_type(const ClrMeta *c, const uint8_t *p, size_t n, size_t *pos,
                        Buf *o, int depth);

static int clr_sig_method(const ClrMeta *c, const uint8_t *p, size_t n,
                          Buf *o, int depth)
{
    if (!n) { buf_lit(o, "void()"); return 0; }
    size_t pos = 0;
    uint8_t cc = p[pos++];
    if (cc & 0x10) {
        uint32_t g = 0;
        if (!clr_cu(p, n, &pos, &g)) return 0;
    }
    uint32_t pc = 0;
    if (!clr_cu(p, n, &pos, &pc)) return 0;
    if (pc > 256) return 0;
    if (!clr_sig_type(c, p, n, &pos, o, depth + 1)) return 0;
    buf_lit(o, "(");
    int first = 1;
    for (uint32_t i = 0; i < pc; ++i) {
        if (pos >= n) break;
        if (p[pos] == 0x41) { pos++; continue; }
        if (!first) buf_lit(o, ", ");
        first = 0;
        if (!clr_sig_type(c, p, n, &pos, o, depth + 1)) break;
    }
    buf_lit(o, ")");
    return 1;
}

static int clr_sig_type(const ClrMeta *c, const uint8_t *p, size_t n, size_t *pos,
                        Buf *o, int depth)
{
    if (depth > 12 || *pos >= n) return 0;
    uint8_t et = p[(*pos)++];
    switch (et) {
    case 0x01: buf_lit(o, "void"); return 1;
    case 0x02: buf_lit(o, "bool"); return 1;
    case 0x03: buf_lit(o, "char"); return 1;
    case 0x04: buf_lit(o, "i1"); return 1;
    case 0x05: buf_lit(o, "u1"); return 1;
    case 0x06: buf_lit(o, "i2"); return 1;
    case 0x07: buf_lit(o, "u2"); return 1;
    case 0x08: buf_lit(o, "i4"); return 1;
    case 0x09: buf_lit(o, "u4"); return 1;
    case 0x0a: buf_lit(o, "i8"); return 1;
    case 0x0b: buf_lit(o, "u8"); return 1;
    case 0x0c: buf_lit(o, "r4"); return 1;
    case 0x0d: buf_lit(o, "r8"); return 1;
    case 0x0e: buf_lit(o, "string"); return 1;
    case 0x0f:
        if (!clr_sig_type(c, p, n, pos, o, depth + 1)) return 0;
        buf_ch(o, '*'); return 1;
    case 0x10:
        if (!clr_sig_type(c, p, n, pos, o, depth + 1)) return 0;
        buf_ch(o, '&'); return 1;
    case 0x11:
    case 0x12: {
        uint32_t v = 0;
        if (!clr_cu(p, n, pos, &v)) return 0;
        Buf tmp = {0};
        if (clr_resolve_typedeforref(c, v, &tmp) && tmp.len)
            buf_put(o, tmp.data, tmp.len);
        else {
            char t[32];
            snprintf(t, sizeof t, "<type#%u>", v);
            buf_lit(o, t);
        }
        free(tmp.data);
        return 1;
    }
    case 0x13:
    case 0x1e: {
        uint32_t v = 0;
        if (!clr_cu(p, n, pos, &v)) return 0;
        char t[32];
        snprintf(t, sizeof t, et == 0x13 ? "!%u" : "!!%u", v);
        buf_lit(o, t);
        return 1;
    }
    case 0x14: {
        if (!clr_sig_type(c, p, n, pos, o, depth + 1)) return 0;
        uint32_t rank = 0;
        if (!clr_cu(p, n, pos, &rank)) return 0;
        uint32_t nsizes = 0, nlo = 0;
        if (!clr_cu(p, n, pos, &nsizes)) return 0;
        for (uint32_t i = 0; i < nsizes; ++i) {
            uint32_t x = 0;
            if (!clr_cu(p, n, pos, &x)) return 0;
        }
        if (!clr_cu(p, n, pos, &nlo)) return 0;
        for (uint32_t i = 0; i < nlo; ++i) {
            uint32_t x = 0;
            if (!clr_cu(p, n, pos, &x)) return 0;
        }
        buf_ch(o, '[');
        if (rank > 1) {
            char t[8];
            snprintf(t, sizeof t, "%u", rank);
            buf_lit(o, t);
        }
        buf_ch(o, ']');
        return 1;
    }
    case 0x15: {
        if (*pos >= n) return 0;
        uint8_t kind = p[(*pos)++];
        uint32_t v = 0;
        if (!clr_cu(p, n, pos, &v)) return 0;
        if (kind == 0x11 || kind == 0x12) {
            Buf tmp = {0};
            if (clr_resolve_typedeforref(c, v, &tmp) && tmp.len)
                buf_put(o, tmp.data, tmp.len);
            else
                buf_lit(o, "?");
            free(tmp.data);
        } else {
            buf_lit(o, "?");
        }
        uint32_t ac = 0;
        if (!clr_cu(p, n, pos, &ac) || ac > 64) return 0;
        buf_ch(o, '<');
        for (uint32_t i = 0; i < ac; ++i) {
            if (i) buf_lit(o, ", ");
            if (!clr_sig_type(c, p, n, pos, o, depth + 1)) break;
        }
        buf_ch(o, '>');
        return 1;
    }
    case 0x1b:
        buf_lit(o, "fnptr ");
        if (!clr_sig_method(c, p + *pos, n - *pos, o, depth + 1)) return 0;
        return 1;
    case 0x1c: buf_lit(o, "object"); return 1;
    case 0x1d:
        if (!clr_sig_type(c, p, n, pos, o, depth + 1)) return 0;
        buf_lit(o, "[]");
        return 1;
    case 0x1f:
    case 0x20: {
        uint32_t v = 0;
        if (!clr_cu(p, n, pos, &v)) return 0;
        return clr_sig_type(c, p, n, pos, o, depth + 1);
    }
    case 0x45: return clr_sig_type(c, p, n, pos, o, depth + 1);
    case 0x41: return clr_sig_type(c, p, n, pos, o, depth + 1);
    default: {
        char t[32];
        snprintf(t, sizeof t, "<et:0x%02x>", et);
        buf_lit(o, t);
        return 0;
    }
    }
}

static void clr_field_type(const ClrMeta *c, const uint8_t *r, Buf *o)
{
    size_t p = 0;
    p += 2;
    p += c->sz_str;
    uint32_t sig = clr_ri(r + p, c->sz_blob);
    const uint8_t *sp = NULL;
    size_t sn = 0;
    if (!clr_get_blob(c, sig, &sp, &sn) || sn < 2) {
        buf_lit(o, "?");
        return;
    }
    size_t pos = 1;
    Buf t = {0};
    clr_sig_type(c, sp, sn, &pos, &t, 0);
    if (t.len) buf_put(o, t.data, t.len);
    else buf_lit(o, "?");
    free(t.data);
}

static void clr_method_sig(const ClrMeta *c, const uint8_t *r, Buf *o)
{
    size_t p = 4 + 2 + 2;
    p += c->sz_str;
    uint32_t sig = clr_ri(r + p, c->sz_blob);
    const uint8_t *sp = NULL;
    size_t sn = 0;
    if (!clr_get_blob(c, sig, &sp, &sn) || !sn) {
        buf_lit(o, "?");
        return;
    }
    Buf t = {0};
    if (clr_sig_method(c, sp, sn, &t, 0) && t.len)
        buf_put(o, t.data, t.len);
    else
        buf_lit(o, "?");
    free(t.data);
}

static void clr_sha1_block(uint32_t h[5], const uint8_t block[64])
{
    uint32_t w[80];
    for (int i = 0; i < 16; ++i)
        w[i] = ((uint32_t)block[i * 4] << 24) | ((uint32_t)block[i * 4 + 1] << 16)
             | ((uint32_t)block[i * 4 + 2] << 8) | block[i * 4 + 3];
    for (int i = 16; i < 80; ++i) {
        uint32_t x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
        w[i] = (x << 1) | (x >> 31);
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    for (int i = 0; i < 80; ++i) {
        uint32_t f, k;
        if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5a827999u; }
        else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1u; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdcu; }
        else { f = b ^ c ^ d; k = 0xca62c1d6u; }
        uint32_t t = ((a << 5) | (a >> 27)) + f + e + k + w[i];
        e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
}

static void clr_sha1(const uint8_t *data, size_t len, uint8_t out[20])
{
    uint32_t h[5] = { 0x67452301u, 0xefcdab89u, 0x98badcfeu,
                      0x10325476u, 0xc3d2e1f0u };
    size_t pos = 0;
    while (len - pos >= 64) {
        clr_sha1_block(h, data + pos);
        pos += 64;
    }
    uint8_t tail[128];
    memset(tail, 0, sizeof tail);
    size_t rem = len - pos;
    if (rem) memcpy(tail, data + pos, rem);
    tail[rem] = 0x80;
    size_t total = rem + 1 + 8 <= 64 ? 64 : 128;
    uint64_t bits = (uint64_t)len * 8;
    for (int i = 0; i < 8; ++i)
        tail[total - 1 - (size_t)i] = (uint8_t)(bits >> (i * 8));
    clr_sha1_block(h, tail);
    if (total > 64) clr_sha1_block(h, tail + 64);
    for (int i = 0; i < 5; ++i) {
        out[i * 4] = (uint8_t)(h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)h[i];
    }
}


/* --------------------------------------------------------- CLR helpers */

typedef struct {
    uint32_t rva, name_i, sig_i, param_i;
    uint16_t impl_flags, flags;
} ClrMethodRow;

typedef struct {
    uint16_t flags;
    uint32_t name_i, sig_i;
} ClrFieldRow;

static void clr_method_parts(const ClrMeta *c, uint32_t row, ClrMethodRow *m)
{
    memset(m, 0, sizeof *m);
    const uint8_t *r = clr_row(c, 6, row);
    if (!r) return;
    size_t p = 0;
    m->rva = rex_rd32(r + p); p += 4;
    m->impl_flags = rex_rd16(r + p); p += 2;
    m->flags = rex_rd16(r + p); p += 2;
    m->name_i = clr_ri(r + p, c->sz_str); p += c->sz_str;
    m->sig_i = clr_ri(r + p, c->sz_blob); p += c->sz_blob;
    m->param_i = clr_ri(r + p, c->idx[8]);
}

static void clr_field_parts(const ClrMeta *c, uint32_t row, ClrFieldRow *fl)
{
    memset(fl, 0, sizeof *fl);
    const uint8_t *r = clr_row(c, 4, row);
    if (!r) return;
    size_t p = 0;
    fl->flags = rex_rd16(r + p); p += 2;
    fl->name_i = clr_ri(r + p, c->sz_str); p += c->sz_str;
    fl->sig_i = clr_ri(r + p, c->sz_blob);
}

static uint32_t clr_td_fieldlist(const ClrMeta *c, uint32_t row)
{
    const uint8_t *r = clr_row(c, 2, row);
    if (!r) return 0;
    size_t p = 4 + 2 * c->sz_str + c->coded_typedeforref;
    return clr_ri(r + p, c->idx[4]);
}

static uint32_t clr_td_methodlist(const ClrMeta *c, uint32_t row)
{
    const uint8_t *r = clr_row(c, 2, row);
    if (!r) return 0;
    size_t p = 4 + 2 * c->sz_str + c->coded_typedeforref + c->idx[4];
    return clr_ri(r + p, c->idx[6]);
}

static uint32_t clr_method_owner(const ClrMeta *c, uint32_t mrow)
{
    if (!c->tables_ok || !c->rows[2] || mrow == 0 || mrow > c->rows[6])
        return 0;
    uint32_t lo = 1, hi = c->rows[2], ans = 0;
    while (lo <= hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        uint32_t ml = clr_td_methodlist(c, mid);
        if (ml && ml <= mrow) { ans = mid; lo = mid + 1; }
        else hi = mid - 1;
    }
    if (!ans) return 0;
    uint32_t nxt = ans < c->rows[2] ? clr_td_methodlist(c, ans + 1)
                                    : c->rows[6] + 1;
    if (mrow >= nxt) return 0;
    return ans;
}

static uint32_t clr_field_owner(const ClrMeta *c, uint32_t frow)
{
    if (!c->tables_ok || !c->rows[2] || frow == 0 || frow > c->rows[4])
        return 0;
    uint32_t lo = 1, hi = c->rows[2], ans = 0;
    while (lo <= hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        uint32_t fl = clr_td_fieldlist(c, mid);
        if (fl && fl <= frow) { ans = mid; lo = mid + 1; }
        else hi = mid - 1;
    }
    if (!ans) return 0;
    uint32_t nxt = ans < c->rows[2] ? clr_td_fieldlist(c, ans + 1)
                                    : c->rows[4] + 1;
    if (frow >= nxt) return 0;
    return ans;
}

static void clr_type_token_name(const ClrMeta *c, uint32_t tok, Buf *o)
{
    uint32_t table = tok >> 24, row = tok & 0xffffffu;
    if (table == 0x02 && row && row <= c->rows[2])
        clr_append_td_name(c, row, o);
    else if (table == 0x01 && row && row <= c->rows[1])
        clr_append_tr_name(c, row, o);
    else {
        char tmp[40];
        snprintf(tmp, sizeof tmp, "<type token 0x%08x>", tok);
        buf_lit(o, tmp);
    }
}

static void clr_method_token_name(const ClrMeta *c, uint32_t tok, Buf *o,
                                  int with_owner)
{
    uint32_t table = tok >> 24, row = tok & 0xffffffu;
    if (table == 0x06 && row && row <= c->rows[6]) {
        ClrMethodRow m;
        clr_method_parts(c, row, &m);
        uint32_t owner = with_owner ? clr_method_owner(c, row) : 0;
        if (owner) {
            clr_append_td_name(c, owner, o);
            buf_lit(o, "::");
        }
        const uint8_t *nm = NULL;
        size_t nl = 0;
        clr_get_str(c, m.name_i, &nm, &nl);
        if (nl) buf_put(o, nm, nl);
        else buf_lit(o, "?");
        return;
    }
    if (table == 0x0a && row && row <= c->rows[10]) {
        const uint8_t *r = clr_row(c, 10, row);
        size_t p = 0;
        uint32_t cls = clr_ri(r + p, c->coded_memberrefparent);
        p += c->coded_memberrefparent;
        uint32_t ni = clr_ri(r + p, c->sz_str);
        uint32_t ctag = cls & 7u, crow = cls >> 3;
        if (ctag == 0 && crow && crow <= c->rows[2]) clr_append_td_name(c, crow, o);
        else if (ctag == 1 && crow && crow <= c->rows[1]) clr_append_tr_name(c, crow, o);
        else if (ctag == 2 && crow && crow <= c->rows[26]) {
            const uint8_t *mr = clr_row(c, 26, crow);
            const uint8_t *s = NULL; size_t n = 0;
            clr_get_str(c, clr_ri(mr, c->sz_str), &s, &n);
            buf_put(o, s, n);
        } else if (ctag == 3 && crow && crow <= c->rows[6]) {
            clr_append_td_name(c, clr_method_owner(c, crow), o);
        } else buf_lit(o, "?");
        buf_lit(o, "::");
        const uint8_t *nm = NULL;
        size_t nl = 0;
        clr_get_str(c, ni, &nm, &nl);
        buf_put(o, nm, nl);
        return;
    }
    if (table == 0x2b && row && row <= c->rows[43]) {
        const uint8_t *r = clr_row(c, 43, row);
        uint32_t mdr = clr_ri(r, c->coded_methoddeforref);
        uint32_t tag = mdr & 1u, idx = mdr >> 1;
        if (tag == 0 && idx && idx <= c->rows[6]) {
            clr_method_token_name(c, 0x06000000u | idx, o, with_owner);
        } else if (idx && idx <= c->rows[10]) {
            clr_method_token_name(c, 0x0a000000u | idx, o, with_owner);
        } else {
            buf_lit(o, "<methodspec>");
        }
        return;
    }
    if (table == 0x04 && row && row <= c->rows[4]) {
        ClrFieldRow fl;
        clr_field_parts(c, row, &fl);
        uint32_t owner = with_owner ? clr_field_owner(c, row) : 0;
        if (owner) {
            clr_append_td_name(c, owner, o);
            buf_lit(o, "::");
        }
        const uint8_t *nm = NULL;
        size_t nl = 0;
        clr_get_str(c, fl.name_i, &nm, &nl);
        buf_put(o, nm, nl);
        return;
    }
    if ((table == 0x01 || table == 0x02) && row) {
        clr_type_token_name(c, tok, o);
        return;
    }
    char tmp[48];
    snprintf(tmp, sizeof tmp, "<token 0x%08x>", tok);
    buf_lit(o, tmp);
}

static int clr_user_string_buf(const ClrMeta *c, uint32_t tok, Buf *o)
{
    const uint8_t *p = NULL;
    size_t n = 0;
    if (!clr_user_string(c, tok, &p, &n)) return 0;
    size_t units = n / 2;
    clr_utf16_to_utf8(p, units, o);
    while (o->len && o->data[o->len - 1] == 0) o->len--;
    return 1;
}

typedef struct {
    int valid;
    int fat;
    int truncated;
    uint32_t code_off;
    uint32_t code_size;
    uint32_t header_size;
    uint16_t max_stack;
    uint32_t local_sig;
    uint32_t flags;
    uint64_t body_off;
    uint64_t body_avail;
} ClrBody;

static int clr_method_body(const ClrMeta *c, uint32_t mrow, ClrBody *b)
{
    memset(b, 0, sizeof *b);
    if (!c->have_pe) return 0;
    ClrMethodRow m;
    clr_method_parts(c, mrow, &m);
    if (!m.rva) return 0;
    uint64_t off = 0, avail = 0;
    if (!pe_rva_to_offset_local(c->pe.map, c->pe.sz, c->pe.secoff, c->pe.nsecs,
                                m.rva, &off, &avail) || avail < 1)
        return 0;
    const uint8_t *p = c->pe.map + off;
    uint8_t h = p[0];
    if ((h & 3u) == 2) {
        b->valid = 1;
        b->fat = 0;
        b->code_size = (uint32_t)(h >> 2);
        b->header_size = 1;
        b->max_stack = 8;
    } else if ((h & 3u) == 3) {
        if (avail < 12) return 0;
        uint16_t fl = rex_rd16(p);
        uint32_t hs = (uint32_t)(fl >> 12) * 4;
        if (hs < 12) hs = 12;
        if (hs > avail) return 0;
        b->valid = 1;
        b->fat = 1;
        b->flags = fl;
        b->max_stack = rex_rd16(p + 2);
        b->code_size = rex_rd32(p + 4);
        b->local_sig = rex_rd32(p + 8);
        b->header_size = hs;
    } else {
        return 0;
    }
    uint64_t code_off = off + b->header_size;
    if (b->code_size > avail - b->header_size) {
        b->code_size = (uint32_t)(avail - b->header_size);
        b->truncated = 1;
    }
    b->code_off = (uint32_t)code_off;
    b->body_off = off;
    b->body_avail = avail;
    return 1;
}

typedef struct {
    uint32_t bit;
    const char *name;
} ClrFlagName;

static void clr_emit_flag_list(Buf *out, const char *key, uint32_t v,
                               const ClrFlagName *tab, size_t n, int *f)
{
    buf_key(out, key, f);
    buf_ch(out, '[');
    int first = 1;
    for (size_t i = 0; i < n; ++i) {
        if ((v & tab[i].bit) != tab[i].bit) continue;
        if (!first) buf_ch(out, ',');
        first = 0;
        buf_json_cstr(out, tab[i].name, strlen(tab[i].name));
    }
    buf_ch(out, ']');
}

static void clr_guid_str(const uint8_t *g, char out[40])
{
    snprintf(out, 40, "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             (uint32_t)g[0] | ((uint32_t)g[1] << 8) | ((uint32_t)g[2] << 16)
             | ((uint32_t)g[3] << 24),
             (uint32_t)g[4] | ((uint32_t)g[5] << 8),
             (uint32_t)g[6] | ((uint32_t)g[7] << 8),
             g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
}

static void clr_emit_token_string(Buf *out, const char *key, uint32_t tok, int *f)
{
    char tmp[16];
    snprintf(tmp, sizeof tmp, "0x%08x", tok);
    buf_key(out, key, f);
    buf_json_cstr(out, tmp, strlen(tmp));
}

static const char *clr_access_name(uint32_t v)
{
    static const char *const names[8] = {
        "private_scope", "private", "fam_and_assem", "assembly",
        "family", "fam_or_assem", "public", "unknown"
    };
    return names[v & 7u];
}

static void clr_emit_pkey(Buf *out, const uint8_t *p, size_t n, int *f)
{
    buf_hex_field(out, "public_key_length", n, f);
    buf_key(out, "public_key_hex", f);
    fmt_hex_blob(out, p, n < 512 ? n : 512);
    if (n > 512) buf_bool_field(out, "public_key_truncated", 1, f);
    if (n && n <= (1u << 20)) {
        uint8_t h[20];
        clr_sha1(p, n, h);
        uint8_t tok[8];
        for (int i = 0; i < 8; ++i) tok[i] = h[19 - i];
        buf_key(out, "public_key_token", f);
        fmt_hex_blob(out, tok, 8);
    }
}

static void clr_emit_assembly(Buf *out, const ClrMeta *c, int *f)
{
    const uint8_t *r = clr_row(c, 32, 1);
    buf_key(out, "assembly", f);
    if (!r) { buf_lit(out, "null"); return; }
    uint32_t hash_alg = rex_rd32(r);
    uint16_t maj = rex_rd16(r + 4), min = rex_rd16(r + 6);
    uint16_t build = rex_rd16(r + 8), rev = rex_rd16(r + 10);
    uint32_t flags = rex_rd32(r + 12);
    size_t p = 16;
    uint32_t pki = clr_ri(r + p, c->sz_blob); p += c->sz_blob;
    uint32_t ni = clr_ri(r + p, c->sz_str); p += c->sz_str;
    uint32_t ci = clr_ri(r + p, c->sz_str);
    const uint8_t *nm = NULL, *cul = NULL;
    size_t nl = 0, cl = 0;
    clr_get_str(c, ni, &nm, &nl);
    clr_get_str(c, ci, &cul, &cl);
    const uint8_t *pkp = NULL;
    size_t pkl = 0;
    clr_get_blob(c, pki, &pkp, &pkl);
    static const ClrFlagName af[] = {
        { 0x0001, "public_key" }, { 0x0100, "retargetable" },
        { 0x2000, "windows_runtime" }, { 0x4000, "disable_jit_optimizer" },
        { 0x8000, "enable_jit_tracking" },
        { 0x0002, "content_type_windows_runtime" },
        { 0x0010, "processor_architecture_msil" },
    };
    buf_ch(out, '{');
    int afirst = 1;
    buf_str_field(out, "name", nm, nl, &afirst);
    char ver[64];
    snprintf(ver, sizeof ver, "%u.%u.%u.%u", maj, min, build, rev);
    buf_str_field(out, "version", (const uint8_t *)ver, strlen(ver), &afirst);
    buf_str_field(out, "culture", cul, cl, &afirst);
    buf_hex_field(out, "flags_raw", flags, &afirst);
    clr_emit_flag_list(out, "flags", flags, af, sizeof af / sizeof af[0], &afirst);
    buf_dec_field(out, "hash_alg_id", hash_alg, &afirst);
    if (pkl) clr_emit_pkey(out, pkp, pkl, &afirst);
    buf_ch(out, '}');
}

static void clr_emit_assembly_refs(Buf *out, const ClrMeta *c, int *f)
{
    static const ClrFlagName arf[] = {
        { 0x0001, "public_key" }, { 0x0100, "retargetable" },
        { 0x0200, "content_type_windows_runtime" },
        { 0x0010, "processor_architecture_msil" },
    };
    uint32_t total = c->rows[35];
    uint64_t lim = total < 256 ? total : 256;
    buf_key(out, "assembly_ref_items", f);
    buf_ch(out, '[');
    for (uint64_t i = 1; i <= lim; ++i) {
        const uint8_t *r = clr_row(c, 35, (uint32_t)i);
        if (!r) break;
        uint16_t maj = rex_rd16(r), min = rex_rd16(r + 2);
        uint16_t build = rex_rd16(r + 4), rev = rex_rd16(r + 6);
        uint32_t flags = rex_rd32(r + 8);
        size_t p = 12;
        uint32_t bti = clr_ri(r + p, c->sz_blob); p += c->sz_blob;
        uint32_t ni = clr_ri(r + p, c->sz_str); p += c->sz_str;
        uint32_t ci = clr_ri(r + p, c->sz_str);
        const uint8_t *nm = NULL, *cul = NULL;
        size_t nl = 0, cl = 0;
        clr_get_str(c, ni, &nm, &nl);
        clr_get_str(c, ci, &cul, &cl);
        const uint8_t *btp = NULL;
        size_t btl = 0;
        clr_get_blob(c, bti, &btp, &btl);
        if (i > 1) buf_ch(out, ',');
        buf_ch(out, '{');
        int xf = 1;
        buf_str_field(out, "name", nm, nl, &xf);
        char ver[64];
        snprintf(ver, sizeof ver, "%u.%u.%u.%u", maj, min, build, rev);
        buf_str_field(out, "version", (const uint8_t *)ver, strlen(ver), &xf);
        buf_str_field(out, "culture", cul, cl, &xf);
        buf_hex_field(out, "flags_raw", flags, &xf);
        clr_emit_flag_list(out, "flags", flags, arf, sizeof arf / sizeof arf[0], &xf);
        if (btl) {
            buf_key(out, "public_key_or_token", &xf);
            fmt_hex_blob(out, btp, btl < 512 ? btl : 512);
            if (flags & 1u) {
                if (btl <= (1u << 20)) {
                    uint8_t h[20], tok[8];
                    clr_sha1(btp, btl, h);
                    for (int k = 0; k < 8; ++k) tok[k] = h[19 - k];
                    buf_key(out, "public_key_token", &xf);
                    fmt_hex_blob(out, tok, 8);
                }
            } else if (btl == 8) {
                buf_key(out, "public_key_token", &xf);
                fmt_hex_blob(out, btp, 8);
            }
        }
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_dec_field(out, "assembly_refs_total", total, f);
    buf_bool_field(out, "assembly_refs_truncated", total > lim, f);
}

static void clr_emit_pinvoke_obj(Buf *out, const ClrMeta *c, uint32_t row, int *f)
{
    const uint8_t *r = clr_row(c, 28, row);
    if (!r) { buf_lit(out, "null"); return; }
    uint16_t mflags = rex_rd16(r);
    size_t p = 2;
    uint32_t mf = clr_ri(r + p, c->coded_memberforwarded);
    p += c->coded_memberforwarded;
    uint32_t ini = clr_ri(r + p, c->sz_str);
    p += c->sz_str;
    uint32_t mi = clr_ri(r + p, c->idx[26]);
    const uint8_t *inm = NULL, *mod = NULL;
    size_t inl = 0, modl = 0;
    clr_get_str(c, ini, &inm, &inl);
    const uint8_t *mr = clr_row(c, 26, mi);
    if (mr) clr_get_str(c, clr_ri(mr, c->sz_str), &mod, &modl);
    const char *charset = "not_spec";
    switch ((mflags >> 1) & 3u) {
    case 1: charset = "ansi"; break;
    case 2: charset = "unicode"; break;
    case 3: charset = "auto"; break;
    default: break;
    }
    const char *callconv = "winapi";
    switch ((mflags >> 8) & 7u) {
    case 2: callconv = "cdecl"; break;
    case 3: callconv = "stdcall"; break;
    case 4: callconv = "thiscall"; break;
    case 5: callconv = "fastcall"; break;
    default: break;
    }
    buf_ch(out, '{');
    int xf = 1;
    buf_str_field(out, "import_name", inm, inl, &xf);
    buf_str_field(out, "module", mod, modl, &xf);
    buf_hex_field(out, "mapping_flags", mflags, &xf);
    buf_key(out, "charset", &xf);
    buf_json_cstr(out, charset, strlen(charset));
    buf_key(out, "call_conv", &xf);
    buf_json_cstr(out, callconv, strlen(callconv));
    buf_bool_field(out, "no_mangle", (mflags & 1u) != 0, &xf);
    buf_bool_field(out, "supports_last_error", (mflags & 0x40u) != 0, &xf);
    buf_bool_field(out, "best_fit_enabled", (mflags & 0x10u) != 0, &xf);
    buf_bool_field(out, "best_fit_disabled", (mflags & 0x20u) != 0, &xf);
    uint32_t tag = mf & 1u, idx = mf >> 1;
    if (tag == 1 && idx && idx <= c->rows[6]) {
        char tok[32];
        snprintf(tok, sizeof tok, "0x%08x", 0x06000000u | idx);
        Buf nb = {0};
        clr_method_token_name(c, 0x06000000u | idx, &nb, 1);
        buf_str_field(out, "method", nb.data ? nb.data : (const uint8_t *)"",
                      nb.len, &xf);
        buf_key(out, "method_token", &xf);
        buf_json_cstr(out, tok, strlen(tok));
        free(nb.data);
    } else if (tag == 0 && idx && idx <= c->rows[4]) {
        char tok[32];
        snprintf(tok, sizeof tok, "0x%08x", 0x04000000u | idx);
        Buf nb = {0};
        clr_method_token_name(c, 0x04000000u | idx, &nb, 1);
        buf_str_field(out, "field", nb.data ? nb.data : (const uint8_t *)"",
                      nb.len, &xf);
        buf_key(out, "field_token", &xf);
        buf_json_cstr(out, tok, strlen(tok));
        free(nb.data);
    }
    buf_ch(out, '}');
}

static void clr_emit_pinvoke_items(Buf *out, const ClrMeta *c, int *f)
{
    uint32_t total = c->rows[28];
    uint64_t lim = total < 128 ? total : 128;
    buf_key(out, "pinvoke_items", f);
    buf_ch(out, '[');
    for (uint64_t i = 1; i <= lim; ++i) {
        if (i > 1) buf_ch(out, ',');
        clr_emit_pinvoke_obj(out, c, (uint32_t)i, f);
    }
    buf_ch(out, ']');
    buf_dec_field(out, "pinvoke_total", total, f);
    buf_bool_field(out, "pinvoke_truncated", total > lim, f);
}

static void clr_emit_manifest_resources(Buf *out, const ClrMeta *c, int *f)
{
    uint32_t total = c->rows[40];
    uint64_t lim = total < 64 ? total : 64;
    buf_key(out, "manifest_resource_items", f);
    buf_ch(out, '[');
    for (uint64_t i = 1; i <= lim; ++i) {
        const uint8_t *r = clr_row(c, 40, (uint32_t)i);
        if (!r) break;
        uint32_t off = rex_rd32(r);
        uint32_t flags = rex_rd32(r + 4);
        size_t p = 8;
        uint32_t ni = clr_ri(r + p, c->sz_str); p += c->sz_str;
        uint32_t impl = clr_ri(r + p, c->coded_implementation);
        const uint8_t *nm = NULL;
        size_t nl = 0;
        clr_get_str(c, ni, &nm, &nl);
        if (i > 1) buf_ch(out, ',');
        buf_ch(out, '{');
        int xf = 1;
        buf_str_field(out, "name", nm, nl, &xf);
        buf_hex_field(out, "offset", off, &xf);
        buf_hex_field(out, "flags", flags, &xf);
        buf_bool_field(out, "public", (flags & 7u) == 1, &xf);
        buf_bool_field(out, "private", (flags & 7u) == 2, &xf);
        buf_dec_field(out, "implementation", impl, &xf);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_dec_field(out, "manifest_resources_total", total, f);
    buf_bool_field(out, "manifest_resources_truncated", total > lim, f);
}

static void clr_emit_interface_items(Buf *out, const ClrMeta *c, int *f)
{
    uint32_t total = c->rows[9];
    uint64_t lim = total < 128 ? total : 128;
    buf_key(out, "interface_impl_items", f);
    buf_ch(out, '[');
    for (uint64_t i = 1; i <= lim; ++i) {
        const uint8_t *r = clr_row(c, 9, (uint32_t)i);
        if (!r) break;
        uint32_t cls = clr_ri(r, c->idx[2]);
        uint32_t itf = clr_ri(r + c->idx[2], c->coded_typedeforref);
        if (i > 1) buf_ch(out, ',');
        buf_ch(out, '{');
        int xf = 1;
        Buf cb = {0}, ib = {0};
        clr_append_td_name(c, cls, &cb);
        clr_resolve_typedeforref(c, itf, &ib);
        buf_str_field(out, "class", cb.data ? cb.data : (const uint8_t *)"",
                      cb.len, &xf);
        buf_str_field(out, "interface", ib.data ? ib.data : (const uint8_t *)"",
                      ib.len, &xf);
        free(cb.data); free(ib.data);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_dec_field(out, "interface_impl_total", total, f);
    buf_bool_field(out, "interface_impl_truncated", total > lim, f);
}

static void clr_emit_type_flags(Buf *out, uint32_t fl, int *f)
{
    static const ClrFlagName tf[] = {
        { 0x20, "interface" }, { 0x80, "abstract" }, { 0x100, "sealed" },
        { 0x400, "special_name" }, { 0x800, "rtspecialname" },
        { 0x1000, "import" }, { 0x2000, "serializable" },
        { 0x4000, "windows_runtime" }, { 0x8000, "has_security" },
        { 0x100000, "before_field_init" },
    };
    buf_key(out, "visibility", f);
    uint32_t vis = fl & 7u;
    const char *vn = vis == 5 ? "nested_public" : vis == 6 ? "nested_private"
                   : vis == 7 ? "nested_family" : vis == 3 ? "nested_assembly"
                   : vis == 4 ? "nested_fam_and_assem" : vis == 2 ? "nested_fam_or_assem"
                   : vis == 1 ? "public" : "not_public";
    buf_json_cstr(out, vn, strlen(vn));
    const char *layout = ((fl >> 3) & 3u) == 2 ? "explicit"
                       : ((fl >> 3) & 3u) == 1 ? "sequential" : "auto";
    buf_key(out, "layout", f);
    buf_json_cstr(out, layout, strlen(layout));
    buf_key(out, "flag_names", f);
    buf_ch(out, '[');
    int first = 1;
    for (size_t i = 0; i < sizeof tf / sizeof tf[0]; ++i) {
        if ((fl & tf[i].bit) != tf[i].bit) continue;
        if (!first) buf_ch(out, ',');
        first = 0;
        buf_json_cstr(out, tf[i].name, strlen(tf[i].name));
    }
    buf_ch(out, ']');
}

static void clr_emit_method_flags(Buf *out, uint32_t fl, int *f)
{
    static const ClrFlagName mf[] = {
        { 0x10, "static" }, { 0x20, "final" }, { 0x40, "virtual" },
        { 0x80, "hide_by_sig" }, { 0x100, "new_slot" }, { 0x400, "abstract" },
        { 0x800, "special_name" }, { 0x1000, "rtspecialname" },
        { 0x2000, "pinvoke_impl" }, { 0x8, "unmanaged_export" },
        { 0x8000, "require_sec_object" },
    };
    buf_key(out, "access", f);
    const char *an = clr_access_name(fl);
    buf_json_cstr(out, an, strlen(an));
    clr_emit_flag_list(out, "flag_names", fl, mf, sizeof mf / sizeof mf[0], f);
}

static void clr_emit_impl_flags(Buf *out, uint32_t fl, int *f)
{
    static const ClrFlagName im[] = {
        { 0x0008, "no_inlining" }, { 0x0010, "forward_ref" },
        { 0x0020, "synchronized" }, { 0x0040, "no_optimization" },
        { 0x0080, "preserve_sig" }, { 0x0100, "aggressive_inlining" },
        { 0x0200, "aggressive_optimization" }, { 0x1000, "internal_call" },
    };
    const char *ct = (fl & 3u) == 0 ? "il" : (fl & 3u) == 1 ? "native"
                   : (fl & 3u) == 2 ? "optil" : "runtime";
    buf_key(out, "code_type", f);
    buf_json_cstr(out, ct, strlen(ct));
    buf_bool_field(out, "managed", (fl & 4u) == 0, f);
    clr_emit_flag_list(out, "impl_flag_names", fl, im,
                       sizeof im / sizeof im[0], f);
}

static void clr_emit_field_flags(Buf *out, uint32_t fl, int *f)
{
    static const ClrFlagName ff[] = {
        { 0x10, "static" }, { 0x20, "init_only" }, { 0x40, "literal" },
        { 0x80, "not_serialized" }, { 0x100, "has_field_rva" },
        { 0x200, "special_name" }, { 0x400, "rtspecialname" },
        { 0x1000, "has_field_marshal" }, { 0x2000, "pinvoke_impl" },
        { 0x8000, "has_default" },
    };
    buf_key(out, "access", f);
    const char *an = clr_access_name(fl);
    buf_json_cstr(out, an, strlen(an));
    clr_emit_flag_list(out, "flag_names", fl, ff, sizeof ff / sizeof ff[0], f);
}

static void clr_emit_type_item(Buf *out, const ClrMeta *c, uint32_t row,
                               const uint32_t *nested, const uint32_t *pinv,
                               int *f)
{
    const uint8_t *r = clr_row(c, 2, row);
    uint32_t fl = 0, ext = 0, fstart = 0, mstart = 0;
    const uint8_t *ns = NULL, *nm = NULL;
    size_t nsl = 0, nml = 0;
    clr_td_parts(c, row, &fl, &ns, &nsl, &nm, &nml, &ext, &fstart, &mstart);
    uint32_t fend = row < c->rows[2] ? clr_td_fieldlist(c, row + 1) : c->rows[4] + 1;
    uint32_t mend = row < c->rows[2] ? clr_td_methodlist(c, row + 1) : c->rows[6] + 1;
    if (!fstart) fstart = 1;
    if (!mstart) mstart = 1;
    if (fend <= fstart) fend = fstart;
    if (mend <= mstart) mend = mstart;
    if (fend > c->rows[4] + 1) fend = c->rows[4] + 1;
    if (mend > c->rows[6] + 1) mend = c->rows[6] + 1;

    buf_ch(out, '{');
    int xf = 1;
    buf_hex_field(out, "token", 0x02000000u | row, &xf);
    buf_dec_field(out, "row", row, &xf);
    buf_str_field(out, "namespace", ns, nsl, &xf);
    buf_str_field(out, "name", nm, nml, &xf);
    Buf full = {0};
    if (nsl) { buf_put(&full, ns, nsl); buf_ch(&full, '.'); }
    buf_put(&full, nm, nml);
    buf_str_field(out, "full_name", full.data ? full.data : (const uint8_t *)"",
                  full.len, &xf);
    free(full.data);
    buf_hex_field(out, "flags_raw", fl, &xf);
    clr_emit_type_flags(out, fl, &xf);
    if (ext) {
        Buf bt = {0};
        if (clr_resolve_typedeforref(c, ext, &bt) && bt.len)
            buf_str_field(out, "base_type", bt.data, bt.len, &xf);
        else
            buf_str_field(out, "base_type", (const uint8_t *)"?", 1, &xf);
        free(bt.data);
    } else {
        buf_str_field(out, "base_type", (const uint8_t *)"System.Object", 13, &xf);
    }
    if (nested && row <= c->rows[2] && nested[row]) {
        Buf en = {0};
        clr_append_td_name(c, nested[row], &en);
        buf_str_field(out, "enclosing_type", en.data ? en.data
                      : (const uint8_t *)"", en.len, &xf);
        free(en.data);
    }
    uint64_t fcount = fend > fstart ? (uint64_t)(fend - fstart) : 0;
    uint64_t mcount = mend > mstart ? (uint64_t)(mend - mstart) : 0;
    buf_dec_field(out, "field_count", fcount, &xf);
    buf_dec_field(out, "method_count", mcount, &xf);

    uint64_t flim = fcount < 128 ? fcount : 128;
    buf_key(out, "fields", &xf);
    buf_ch(out, '[');
    for (uint64_t i = 0; i < flim; ++i) {
        uint32_t frow = fstart + (uint32_t)i;
        ClrFieldRow fr;
        clr_field_parts(c, frow, &fr);
        const uint8_t *fnm = NULL;
        size_t fnl = 0;
        clr_get_str(c, fr.name_i, &fnm, &fnl);
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int ff = 1;
        buf_hex_field(out, "token", 0x04000000u | frow, &ff);
        buf_str_field(out, "name", fnm, fnl, &ff);
        buf_hex_field(out, "flags_raw", fr.flags, &ff);
        clr_emit_field_flags(out, fr.flags, &ff);
        const uint8_t *frp = clr_row(c, 4, frow);
        if (frp) {
            Buf ft = {0};
            clr_field_type(c, frp, &ft);
            buf_str_field(out, "type", ft.data ? ft.data
                          : (const uint8_t *)"?", ft.len, &ff);
            free(ft.data);
        }
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    if (fcount > flim) buf_bool_field(out, "fields_truncated", 1, &xf);

    uint64_t mlim = mcount < 128 ? mcount : 128;
    buf_key(out, "methods", &xf);
    buf_ch(out, '[');
    for (uint64_t i = 0; i < mlim; ++i) {
        uint32_t mrow = mstart + (uint32_t)i;
        ClrMethodRow mr;
        clr_method_parts(c, mrow, &mr);
        const uint8_t *mnm = NULL;
        size_t mnl = 0;
        clr_get_str(c, mr.name_i, &mnm, &mnl);
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int mf2 = 1;
        buf_hex_field(out, "token", 0x06000000u | mrow, &mf2);
        buf_dec_field(out, "row", mrow, &mf2);
        buf_str_field(out, "name", mnm, mnl, &mf2);
        if (mr.rva) buf_hex_field(out, "rva", mr.rva, &mf2);
        buf_hex_field(out, "flags_raw", mr.flags, &mf2);
        clr_emit_method_flags(out, mr.flags, &mf2);
        buf_hex_field(out, "impl_flags_raw", mr.impl_flags, &mf2);
        clr_emit_impl_flags(out, mr.impl_flags, &mf2);
        const uint8_t *mrp = clr_row(c, 6, mrow);
        if (mrp) {
            Buf ms = {0};
            clr_method_sig(c, mrp, &ms);
            buf_str_field(out, "signature", ms.data ? ms.data
                          : (const uint8_t *)"?", ms.len, &mf2);
            free(ms.data);
        }
        if ((mr.impl_flags & 3u) == 0 && mr.rva) {
            ClrBody b;
            if (clr_method_body(c, mrow, &b) && b.valid) {
                buf_key(out, "body", &mf2);
                buf_ch(out, '{');
                int bf = 1;
                buf_key(out, "header", &bf);
                buf_json_cstr(out, b.fat ? "fat" : "tiny", b.fat ? 3 : 4);
                buf_hex_field(out, "code_size", b.code_size, &bf);
                buf_dec_field(out, "max_stack", b.max_stack, &bf);
                if (b.fat && b.local_sig)
                    buf_hex_field(out, "local_var_sig_token", b.local_sig, &bf);
                if (b.truncated) buf_bool_field(out, "truncated", 1, &bf);
                buf_ch(out, '}');
            }
        }
        /* Parameter names (sequence > 0, bounded). */
        uint32_t pstart = mr.param_i;
        uint32_t pend = c->rows[8] + 1;
        if (mrow < c->rows[6]) {
            ClrMethodRow nmr;
            clr_method_parts(c, mrow + 1, &nmr);
            pend = nmr.param_i;
        }
        if (pend <= pstart) pend = pstart;
        if (pend > c->rows[8] + 1) pend = c->rows[8] + 1;
        uint64_t pc = pend > pstart ? (uint64_t)(pend - pstart) : 0;
        if (pc) {
            uint64_t plim = pc < 32 ? pc : 32;
            int any = 0;
            buf_key(out, "param_names", &mf2);
            buf_ch(out, '[');
            for (uint64_t pi = 0; pi < plim; ++pi) {
                const uint8_t *pr = clr_row(c, 8, pstart + (uint32_t)pi);
                if (!pr) break;
                uint16_t seq = rex_rd16(pr + 2);
                if (!seq) continue;
                uint32_t pni = clr_ri(pr + 4, c->sz_str);
                const uint8_t *pn = NULL;
                size_t pnl = 0;
                clr_get_str(c, pni, &pn, &pnl);
                if (!pnl) continue;
                if (any) buf_ch(out, ',');
                any = 1;
                buf_json_str(out, pn, pnl);
            }
            buf_ch(out, ']');
        }
        if (pinv && mrow <= c->rows[6] && pinv[mrow]) {
            buf_key(out, "pinvoke", &mf2);
            clr_emit_pinvoke_obj(out, c, pinv[mrow], &mf2);
        }
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    if (mcount > mlim) buf_bool_field(out, "methods_truncated", 1, &xf);
    buf_ch(out, '}');
}

static void clr_emit_header_flags(Buf *out, uint32_t fl, int *f)
{
    static const ClrFlagName cf[] = {
        { 0x00000001, "il_only" }, { 0x00000002, "32bit_required" },
        { 0x00000004, "il_library" }, { 0x00000008, "strong_name_signed" },
        { 0x00000010, "native_entry_point" }, { 0x00000020, "track_debug_data" },
        { 0x00008000, "32bit_preferred" },
    };
    buf_hex_field(out, "flags_raw", fl, f);
    clr_emit_flag_list(out, "flags", fl, cf, sizeof cf / sizeof cf[0], f);
}

static int clr_compare_substr(const uint8_t *hay, size_t hn,
                              const uint8_t *needle, size_t nn)
{
    if (!nn) return 1;
    if (nn > hn) return 0;
    for (size_t i = 0; i + nn <= hn; ++i)
        if (memcmp(hay + i, needle, nn) == 0) return 1;
    return 0;
}

static int emit_clr_query(Buf *out, const uint8_t *path, size_t path_len,
                          uint64_t cursor, uint64_t limit,
                          const uint8_t *filter, size_t filter_len)
{
    if (limit == 0) limit = 64;
    if (limit > 512) limit = 512;
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    PeMeta pm;
    if (!pe_parse_meta(map, sz, &pm)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    ClrMeta c;
    if (!clr_parse(&pm, &c)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    if (cursor > c.rows[2]) {
        fmt_close_map(map, sz);
        return AN_ERR_CURSOR;
    }
    uint32_t *nested = NULL;
    uint32_t *pinv = NULL;
    if (c.tables_ok && c.rows[2] && c.rows[2] <= CLR_MAX_TYPEDEFS
        && c.rows[41]) {
        nested = calloc(c.rows[2] + 1, sizeof *nested);
        if (nested) {
            for (uint32_t i = 1; i <= c.rows[41]; ++i) {
                const uint8_t *r = clr_row(&c, 41, i);
                if (!r) break;
                uint32_t nc = clr_ri(r, c.idx[2]);
                uint32_t ec = clr_ri(r + c.idx[2], c.idx[2]);
                if (nc && nc <= c.rows[2] && ec && ec <= c.rows[2])
                    nested[nc] = ec;
            }
        }
    }
    if (c.tables_ok && c.rows[6] && c.rows[6] <= CLR_MAX_ROWS && c.rows[28]) {
        pinv = calloc(c.rows[6] + 1, sizeof *pinv);
        if (pinv) {
            for (uint32_t i = 1; i <= c.rows[28]; ++i) {
                const uint8_t *r = clr_row(&c, 28, i);
                if (!r) break;
                uint32_t mf = clr_ri(r + 2, c.coded_memberforwarded);
                uint32_t tag = mf & 1u, idx = mf >> 1;
                if (tag == 1 && idx && idx <= c.rows[6] && !pinv[idx])
                    pinv[idx] = i;
            }
        }
    }

    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, "CLR", 3);
    buf_key(out, "runtime_version", &f);
    buf_json_cstr(out, c.version_set ? c.version : "", strlen(c.version_set ? c.version : ""));
    char mdver[32];
    snprintf(mdver, sizeof mdver, "%u.%u", c.md_major, c.md_minor);
    buf_str_field(out, "metadata_version", (const uint8_t *)mdver, strlen(mdver), &f);
    snprintf(mdver, sizeof mdver, "%u.%u", c.hdr_major, c.hdr_minor);
    buf_str_field(out, "header_version", (const uint8_t *)mdver, strlen(mdver), &f);

    buf_key(out, "header", &f);
    buf_ch(out, '{');
    int hf = 1;
    clr_emit_header_flags(out, c.hdr_flags, &hf);
    clr_emit_token_string(out, "entry_point_token", c.entry_token, &hf);
    if (c.entry_token) {
        Buf ep = {0};
        if ((c.entry_token >> 24) == 0x06 || (c.entry_token >> 24) == 0x0a
            || (c.entry_token >> 24) == 0x2b)
            clr_method_token_name(&c, c.entry_token, &ep, 1);
        if (ep.len)
            buf_str_field(out, "entry_point_method", ep.data, ep.len, &hf);
        free(ep.data);
    }
    buf_hex_field(out, "metadata_rva", c.metadata_rva, &hf);
    buf_hex_field(out, "metadata_size", c.metadata_size, &hf);
    if (c.resources_rva) {
        buf_hex_field(out, "resources_rva", c.resources_rva, &hf);
        buf_hex_field(out, "resources_size", c.resources_size, &hf);
    }
    if (c.strongname_rva) {
        buf_hex_field(out, "strong_name_rva", c.strongname_rva, &hf);
        buf_hex_field(out, "strong_name_size", c.strongname_size, &hf);
    }
    if (c.vtable_fixups_rva) {
        buf_hex_field(out, "vtable_fixups_rva", c.vtable_fixups_rva, &hf);
        buf_hex_field(out, "vtable_fixups_size", c.vtable_fixups_size, &hf);
    }
    if (c.managed_native_rva) {
        buf_hex_field(out, "managed_native_header_rva", c.managed_native_rva, &hf);
        buf_hex_field(out, "managed_native_header_size", c.managed_native_size, &hf);
    }
    buf_key(out, "streams", &hf);
    buf_ch(out, '[');
    for (size_t i = 0; i < c.nstreams; ++i) {
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int sf = 1;
        buf_str_field(out, "name", (const uint8_t *)c.streams[i].name,
                      strlen(c.streams[i].name), &sf);
        buf_hex_field(out, "offset", c.streams[i].off, &sf);
        buf_hex_field(out, "size", c.streams[i].size, &sf);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_ch(out, '}');

    /* Module row. */
    buf_key(out, "module", &f);
    const uint8_t *modr = clr_row(&c, 0, 1);
    if (modr) {
        uint32_t mi = clr_ri(modr + 2, c.sz_str);
        uint32_t mv = clr_ri(modr + 2 + c.sz_str, c.sz_guid);
        const uint8_t *mn = NULL;
        size_t mnl = 0;
        clr_get_str(&c, mi, &mn, &mnl);
        buf_ch(out, '{');
        int mf = 1;
        buf_str_field(out, "name", mn, mnl, &mf);
        if (mv && c.guid && (uint64_t)(mv - 1) * 16 + 16 <= c.guid_len) {
            char gs[40];
            clr_guid_str(c.guid + (uint64_t)(mv - 1) * 16, gs);
            buf_str_field(out, "mvid", (const uint8_t *)gs, 36, &mf);
        }
        buf_ch(out, '}');
    } else {
        buf_lit(out, "null");
    }

    clr_emit_assembly(out, &c, &f);
    clr_emit_assembly_refs(out, &c, &f);
    clr_emit_manifest_resources(out, &c, &f);

    /* ModuleRef names. */
    uint32_t mrt = c.tables_ok ? c.rows[26] : 0;
    uint64_t mrlim = mrt < 64 ? mrt : 64;
    buf_key(out, "module_ref_items", &f);
    buf_ch(out, '[');
    for (uint64_t i = 1; i <= mrlim; ++i) {
        const uint8_t *r = clr_row(&c, 26, (uint32_t)i);
        if (!r) break;
        const uint8_t *nm = NULL;
        size_t nl = 0;
        clr_get_str(&c, clr_ri(r, c.sz_str), &nm, &nl);
        if (i > 1) buf_ch(out, ',');
        buf_json_str(out, nm, nl);
    }
    buf_ch(out, ']');
    buf_dec_field(out, "module_refs_total", mrt, &f);

    clr_emit_pinvoke_items(out, &c, &f);
    clr_emit_interface_items(out, &c, &f);

    /* Tables summary. */
    buf_key(out, "tables", &f);
    buf_ch(out, '[');
    int tfirst = 1;
    if (c.tables_ok) {
        for (int i = 0; i < 45; ++i) {
            if (!c.rows[i]) continue;
            if (!tfirst) buf_ch(out, ',');
            tfirst = 0;
            buf_ch(out, '{');
            int tf = 1;
            buf_dec_field(out, "id", (uint64_t)i, &tf);
            buf_str_field(out, "name", (const uint8_t *)clr_table_names[i],
                          strlen(clr_table_names[i]), &tf);
            buf_dec_field(out, "rows", c.rows[i], &tf);
            buf_ch(out, '}');
        }
    }
    buf_ch(out, ']');
    buf_bool_field(out, "tables_complete", c.tables_ok, &f);

    /* TypeDef page. */
    uint32_t ntypes = c.tables_ok ? c.rows[2] : 0;
    uint64_t emitted = 0, next = 0;
    int more = 0;
    buf_key(out, "type_items", &f);
    buf_ch(out, '[');
    for (uint64_t i = cursor; i < ntypes; ++i) {
        uint32_t row = (uint32_t)i + 1;
        if (filter_len) {
            uint32_t tfl = 0, ext = 0;
            const uint8_t *ns = NULL, *nm = NULL;
            size_t nsl = 0, nml = 0;
            clr_td_parts(&c, row, &tfl, &ns, &nsl, &nm, &nml, &ext, NULL, NULL);
            Buf full = {0};
            if (nsl) { buf_put(&full, ns, nsl); buf_ch(&full, '.'); }
            buf_put(&full, nm, nml);
            int match = clr_compare_substr(full.data ? full.data
                                          : (const uint8_t *)"",
                                          full.len, filter, filter_len);
            free(full.data);
            if (!match) continue;
        }
        if (emitted >= limit) {
            more = 1;
            next = i;
            break;
        }
        if (emitted) buf_ch(out, ',');
        clr_emit_type_item(out, &c, row, nested, pinv, &f);
        emitted++;
    }
    buf_ch(out, ']');
    buf_dec_field(out, "types_total", ntypes, &f);
    buf_dec_field(out, "types_emitted", emitted, &f);
    buf_bool_field(out, "types_truncated", more, &f);
    if (more) buf_dec_field(out, "next_cursor", next, &f);
    buf_key(out, "stop_reason", &f);
    buf_json_cstr(out, more ? "page_limit" : "end", more ? 10 : 3);
    buf_ch(out, '}');
    free(nested);
    free(pinv);
    fmt_close_map(map, sz);
    return AN_OK;
}

static int clr_pe_runtime_present(const uint8_t *map, size_t sz)
{
    PeMeta pm;
    if (!pe_parse_meta(map, sz, &pm))
        return 0;
    if (pm.ndirs <= 14 || !pm.dirs[14][0] || !pm.dirs[14][1])
        return 0;
    uint64_t hoff = 0, havail = 0;
    if (!pe_rva_to_offset_local(map, sz, pm.secoff, pm.nsecs,
                                pm.dirs[14][0], &hoff, &havail)
        || havail < 72)
        return 0;
    uint32_t md_rva = rex_rd32(map + hoff + 8);
    uint32_t md_size = rex_rd32(map + hoff + 12);
    if (!md_rva || md_size < 20)
        return 0;
    uint64_t moff = 0, mavail = 0;
    if (!pe_rva_to_offset_local(map, sz, pm.secoff, pm.nsecs,
                                md_rva, &moff, &mavail) || mavail < 20)
        return 0;
    return rex_rd32(map + moff) == 0x424a5342u;
}
