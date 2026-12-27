/* Deep PE metadata: Rich header, resources/version/manifest, delay imports,
   load config, debug directory entries, x64 unwind entries, Authenticode
   certificate table and TLS directory. Bounded and read-only. */

static int pe2_rva_ptr(const PeMeta *m, uint32_t rva, size_t need,
                       const uint8_t **ptr, uint64_t *off_out, uint64_t *avail_out)
{
    uint64_t off = 0, avail = 0;
    if (!pe_rva_to_offset_local(m->map, m->sz, m->secoff, m->nsecs,
                                rva, &off, &avail) || avail < need)
        return 0;
    if (ptr) *ptr = m->map + off;
    if (off_out) *off_out = off;
    if (avail_out) *avail_out = avail;
    return 1;
}

static const char *pe2_dir_name(int idx)
{
    static const char *const names[16] = {
        "export", "import", "resource", "exception", "security", "basereloc",
        "debug", "architecture", "globalptr", "tls", "load_config",
        "bound_import", "iat", "delay_import", "clr_runtime", "reserved"
    };
    return idx >= 0 && idx < 16 ? names[idx] : "unknown";
}

static const char *pe2_debug_type_name(uint32_t t)
{
    switch (t) {
    case 0: return "unknown";
    case 1: return "coff";
    case 2: return "codeview";
    case 3: return "fpo";
    case 4: return "misc";
    case 5: return "exception";
    case 6: return "fixup";
    case 7: return "omap_to_src";
    case 8: return "omap_from_src";
    case 9: return "borland";
    case 10: return "reserved10";
    case 11: return "clsid";
    case 12: return "vc_feature";
    case 13: return "pogo";
    case 14: return "iltcg";
    case 15: return "reserved15";
    case 16: return "repro";
    case 17: return "embedded_portable_pdb";
    case 18: return "pogo_repro";
    case 19: return "coff_group";
    case 20: return "embedded_portable_pdb";
    default: return "other";
    }
}

static const char *pe2_res_type_name(uint32_t id)
{
    switch (id) {
    case 1: return "cursor";
    case 2: return "bitmap";
    case 3: return "icon";
    case 4: return "menu";
    case 5: return "dialog";
    case 6: return "string";
    case 7: return "fontdir";
    case 8: return "font";
    case 9: return "accelerator";
    case 10: return "rcdata";
    case 11: return "messagetable";
    case 12: return "group_cursor";
    case 14: return "group_icon";
    case 16: return "version";
    case 17: return "dlginclude";
    case 19: return "plugplay";
    case 20: return "vxd";
    case 21: return "anicursor";
    case 22: return "aniicon";
    case 23: return "html";
    case 24: return "manifest";
    default: return NULL;
    }
}

static void pe_emit_rich_header(Buf *out, const PeMeta *m, int *f)
{
    uint32_t peoff = m->sz >= 64 ? rex_rd32(m->map + 60) : 0;
    size_t lim = peoff < m->sz ? (size_t)peoff : m->sz;
    if (lim > 4096) lim = 4096;
    uint64_t dpos = 0, rpos = 0, key = 0;
    int found = 0;
    for (size_t r = 0; r + 8 <= lim && !found; ++r) {
        if (memcmp(m->map + r, "Rich", 4) != 0)
            continue;
        uint32_t k = rex_rd32(m->map + r + 4);
        for (size_t d = 0; d + 16 <= r; d += 4) {
            if ((uint32_t)(rex_rd32(m->map + d) ^ k) == 0x536e6144u) {
                dpos = d;
                rpos = r;
                key = k;
                found = 1;
                break;
            }
        }
    }
    buf_key(out, "rich_header", f);
    buf_ch(out, '{');
    int rf = 1;
    buf_bool_field(out, "present", found, &rf);
    if (found) {
        buf_hex_field(out, "offset", dpos, &rf);
        buf_hex_field(out, "xor_key", key, &rf);
        buf_key(out, "entries", &rf);
        buf_ch(out, '[');
        size_t n = 0;
        for (size_t p = (size_t)dpos + 16; p + 8 <= rpos && n < 64; p += 8, ++n) {
            uint32_t raw = (uint32_t)(rex_rd32(m->map + p) ^ (uint32_t)key);
            uint32_t count = (uint32_t)(rex_rd32(m->map + p + 4) ^ (uint32_t)key);
            if (n) buf_ch(out, ',');
            buf_ch(out, '{');
            int ef = 1;
            buf_hex_field(out, "compid", raw, &ef);
            buf_dec_field(out, "product_id", raw >> 16, &ef);
            buf_dec_field(out, "build_id", raw & 0xffffu, &ef);
            buf_dec_field(out, "count", count, &ef);
            buf_ch(out, '}');
        }
        buf_ch(out, ']');
        buf_dec_field(out, "entries_emitted", n, &rf);
    }
    buf_ch(out, '}');
}

static void pe2_utf16_to_utf8(const uint8_t *p, size_t units, Buf *o)
{
    for (size_t i = 0; i < units; ++i) {
        uint32_t u = rex_rd16(p + i * 2);
        if (u == 0) break;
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
            buf_ch(o, (char)(0x80 | (u & 0x3f)));
        } else if (u < 0x10000) {
            buf_ch(o, (char)(0xe0 | (u >> 12)));
            buf_ch(o, (char)(0x80 | ((u >> 6) & 0x3f)));
            buf_ch(o, (char)(0x80 | (u & 0x3f)));
        } else {
            buf_ch(o, (char)(0xf0 | (u >> 18)));
            buf_ch(o, (char)(0x80 | ((u >> 12) & 0x3f)));
            buf_ch(o, (char)(0x80 | ((u >> 6) & 0x3f)));
            buf_ch(o, (char)(0x80 | (u & 0x3f)));
        }
    }
}

typedef struct {
    int present;
    int has_fixed;
    char file_version[64];
    char product_version[64];
    uint32_t file_flags_mask, file_flags, file_os, file_type, file_subtype;
    uint64_t file_date;
    uint32_t fixed_sig;
    char key[32][64];
    char val[32][256];
    size_t nstr;
    uint16_t trans_lang[8], trans_cp[8];
    size_t ntrans;
} PeVers;

static int pe2_ver_key_is(const uint8_t *k, size_t n, const char *s)
{
    size_t l = strlen(s);
    return n == l && memcmp(k, s, l) == 0;
}

static void pe2_ver_parse_node(PeVers *v, const uint8_t *d, size_t len,
                               size_t off, int depth, int in_strtable,
                               const char *parent)
{
    if (depth > 5 || off + 6 > len)
        return;
    uint16_t wlen = rex_rd16(d + off);
    uint16_t vlen = rex_rd16(d + off + 2);
    uint16_t type = rex_rd16(d + off + 4);
    if (wlen < 6 || off + wlen > len)
        return;
    size_t pos = off + 6;
    size_t kstart = pos;
    while (pos + 2 <= off + wlen && rex_rd16(d + pos) != 0)
        pos += 2;
    if (pos + 2 > off + wlen)
        return;
    size_t kunits = (pos - kstart) / 2;
    if (kunits > 120) kunits = 120;
    Buf key = {0};
    pe2_utf16_to_utf8(d + kstart, kunits, &key);
    char keyz[128];
    size_t kzl = key.len < sizeof keyz - 1 ? key.len : sizeof keyz - 1;
    if (key.data && kzl) memcpy(keyz, key.data, kzl);
    keyz[kzl] = 0;
    pos += 2;
    size_t aligned = (pos + 3) & ~(size_t)3;
    if (aligned < pos || aligned > off + wlen) aligned = pos;
    size_t vbytes = type == 1 ? (size_t)vlen * 2 : (size_t)vlen;
    if (pos > off + wlen || vbytes > off + wlen - aligned)
        vbytes = 0;
    const uint8_t *valp = d + aligned;
    int known_strtable = in_strtable;
    int is_locale_table = parent && !strcmp(parent, "StringFileInfo")
                          && key.len == 8;
    if (key.data && pe2_ver_key_is(key.data, key.len, "VS_VERSION_INFO")) {
        v->present = 1;
        if (vbytes >= 52 && rex_rd32(valp) == 0xfeef04bdu) {
            v->has_fixed = 1;
            v->fixed_sig = rex_rd32(valp);
            uint32_t fms = rex_rd32(valp + 8), fls = rex_rd32(valp + 12);
            uint32_t pms = rex_rd32(valp + 16), pls = rex_rd32(valp + 20);
            snprintf(v->file_version, sizeof v->file_version, "%u.%u.%u.%u",
                     fms >> 16, fms & 0xffff, fls >> 16, fls & 0xffff);
            snprintf(v->product_version, sizeof v->product_version, "%u.%u.%u.%u",
                     pms >> 16, pms & 0xffff, pls >> 16, pls & 0xffff);
            v->file_flags_mask = rex_rd32(valp + 24);
            v->file_flags = rex_rd32(valp + 28);
            v->file_os = rex_rd32(valp + 32);
            v->file_type = rex_rd32(valp + 36);
            v->file_subtype = rex_rd32(valp + 40);
            v->file_date = ((uint64_t)rex_rd32(valp + 44) << 32) | rex_rd32(valp + 48);
        }
    } else if (key.data && (pe2_ver_key_is(key.data, key.len, "StringTable")
                           || is_locale_table)) {
        known_strtable = 1;
    } else if (parent && !strcmp(parent, "Translation") && vbytes >= 4) {
        size_t pairs = vbytes / 4;
        if (pairs > 8) pairs = 8;
        for (size_t i = 0; i < pairs && v->ntrans < 8; ++i) {
            uint32_t t = rex_rd32(valp + i * 4);
            v->trans_lang[v->ntrans] = (uint16_t)(t & 0xffff);
            v->trans_cp[v->ntrans] = (uint16_t)(t >> 16);
            v->ntrans++;
        }
    } else if (in_strtable && type == 1 && key.data && v->nstr < 32) {
        size_t sidx = v->nstr++;
        size_t kl = key.len < sizeof v->key[0] - 1 ? key.len : sizeof v->key[0] - 1;
        memcpy(v->key[sidx], key.data, kl);
        v->key[sidx][kl] = 0;
        Buf sv = {0};
        pe2_utf16_to_utf8(d + aligned, (size_t)vlen, &sv);
        if (sv.len > 255) sv.len = 255;
        if (sv.data) memcpy(v->val[sidx], sv.data, sv.len);
        v->val[sidx][sv.len] = 0;
        free(sv.data);
    } else if (key.data && pe2_ver_key_is(key.data, key.len, "Translation")) {
        /* VarFileInfo Translation value is a DWORD array. */
        if (vbytes >= 4) {
            size_t pairs = vbytes / 4;
            if (pairs > 8) pairs = 8;
            for (size_t i = 0; i < pairs && v->ntrans < 8; ++i) {
                uint32_t t = rex_rd32(valp + i * 4);
                v->trans_lang[v->ntrans] = (uint16_t)(t & 0xffff);
                v->trans_cp[v->ntrans] = (uint16_t)(t >> 16);
                v->ntrans++;
            }
        }
    }
    (void)parent;
    /* Recurse into child nodes after value (only for container nodes). */
    int container = 0;
    if (key.data) {
        if (pe2_ver_key_is(key.data, key.len, "VS_VERSION_INFO")
            || pe2_ver_key_is(key.data, key.len, "StringFileInfo")
            || pe2_ver_key_is(key.data, key.len, "VarFileInfo")
            || pe2_ver_key_is(key.data, key.len, "StringTable"))
            container = 1;
        if (is_locale_table) container = 1;
    }
    if (!container) {
        free(key.data);
        return;
    }
    size_t child = aligned + vbytes;
    child = (child + 3) & ~(size_t)3;
    int guard = 0;
    while (child + 6 <= off + wlen && guard++ < 128) {
        uint16_t clen = rex_rd16(d + child);
        if (clen < 6 || child + clen > off + wlen)
            break;
        pe2_ver_parse_node(v, d, len, child, depth + 1, known_strtable, keyz);
        child = (child + clen + 3) & ~(size_t)3;
    }
    free(key.data);
}

static int pe2_find_attr(const uint8_t *p, size_t n, const char *elem,
                         const char *attr, char *out, size_t cap)
{
    out[0] = 0;
    size_t el = strlen(elem), al = strlen(attr);
    for (size_t i = 0; i + el + al + 3 <= n; ++i) {
        if (memcmp(p + i, elem, el) != 0)
            continue;
        size_t lim = i + 300 < n ? i + 300 : n;
        for (size_t j = i + el; j + al + 2 < lim; ++j) {
            if ((j == 0 || p[j - 1] <= ' ') && memcmp(p + j, attr, al) == 0) {
                size_t q = j + al;
                while (q < lim && p[q] != '=') q++;
                if (q + 1 >= lim) break;
                q++;
                while (q < lim && (p[q] == ' ' || p[q] == '\t')) q++;
                if (q >= lim) break;
                uint8_t quote = p[q];
                if (quote != '"' && quote != '\'') break;
                q++;
                size_t o = 0;
                while (q < lim && p[q] != quote && o + 1 < cap) {
                    if ((p[q] >= 32 && p[q] < 127) || p[q] >= 0x80)
                        out[o++] = (char)p[q];
                    q++;
                }
                out[o] = 0;
                return o > 0;
            }
        }
    }
    return 0;
}

typedef struct {
    const PeMeta *m;
    Buf *out;
    uint64_t limit;
    uint64_t total, emitted;
    int trunc;
    uint32_t base_rva, base_size;
    uint64_t base_off;
    uint32_t visited;
    int first;
    int have_ver;
    int have_manifest;
    const uint8_t *ver_ptr;
    size_t ver_len;
    const uint8_t *manifest_ptr;
    size_t manifest_len;
} PeResCtx;

static int pe2_res_rel_ptr(const PeResCtx *c, uint32_t rel, size_t need,
                           const uint8_t **p)
{
    if (rel > c->base_size || need > c->base_size - rel)
        return 0;
    if ((uint64_t)rel + need > c->m->sz - c->base_off)
        return 0;
    *p = c->m->map + c->base_off + rel;
    return 1;
}

static void pe2_res_emit_data(PeResCtx *c, Buf *type_s, int has_tid, uint32_t tid,
                              Buf *name_s, int has_nid, uint32_t nid,
                              Buf *lang_s, int has_lid, uint32_t lid,
                              uint32_t data_rel)
{
    const uint8_t *de = NULL;
    if (!pe2_res_rel_ptr(c, data_rel, 16, &de))
        return;
    uint32_t drva = rex_rd32(de);
    uint32_t dsz = rex_rd32(de + 4);
    uint32_t codepage = rex_rd32(de + 8);
    const uint8_t *dp = NULL;
    uint64_t doff = 0, davail = 0;
    if (!pe2_rva_ptr(c->m, drva, 1, &dp, &doff, &davail))
        return;
    if (dsz > davail) dsz = (uint32_t)davail;
    if (dsz > (64u << 20)) dsz = 64u << 20;
    if (has_tid && tid == 16 && !c->have_ver) {
        c->have_ver = 1;
        c->ver_ptr = dp;
        c->ver_len = dsz;
    }
    if (has_tid && tid == 24 && !c->have_manifest && dsz) {
        c->have_manifest = 1;
        c->manifest_ptr = dp;
        c->manifest_len = dsz;
    }
    c->total++;
    if (c->emitted >= c->limit) {
        c->trunc = 1;
        return;
    }
    if (!c->first) buf_ch(c->out, ',');
    c->first = 0;
    c->emitted++;
    buf_ch(c->out, '{');
    int xf = 1;
    buf_str_field(c->out, "type", type_s->data ? type_s->data : (const uint8_t *)"",
                  type_s->len, &xf);
    if (has_tid) buf_dec_field(c->out, "type_id", tid, &xf);
    buf_str_field(c->out, "name", name_s->data ? name_s->data : (const uint8_t *)"",
                  name_s->len, &xf);
    if (has_nid) buf_dec_field(c->out, "name_id", nid, &xf);
    buf_str_field(c->out, "language", lang_s->data ? lang_s->data : (const uint8_t *)"",
                  lang_s->len, &xf);
    if (has_lid) buf_dec_field(c->out, "language_id", lid, &xf);
    buf_hex_field(c->out, "data_rva", drva, &xf);
    buf_hex_field(c->out, "data_offset", doff, &xf);
    buf_hex_field(c->out, "size", dsz, &xf);
    buf_hex_field(c->out, "code_page", codepage, &xf);
    buf_ch(c->out, '}');
}

static void pe2_res_label_id(Buf *o, uint32_t id, const char *known)
{
    buf_reset(o);
    if (known) { buf_lit(o, known); return; }
    buf_ch(o, '#');
    buf_dec(o, id);
}

static void pe2_res_emit_name(const PeResCtx *c, uint32_t name_field,
                              Buf *label, int *has_id, uint32_t *id_out)
{
    buf_reset(label);
    *has_id = 0;
    if (name_field & 0x80000000u) {
        uint32_t rel = name_field & 0x7fffffff;
        const uint8_t *p = NULL;
        if (!pe2_res_rel_ptr(c, rel, 2, &p)) { buf_lit(label, "?"); return; }
        uint16_t units = rex_rd16(p);
        if (rel + 2 + (uint64_t)units * 2 > c->base_size
            || rel + 2 + (uint64_t)units * 2 > c->m->sz - c->base_off)
            { buf_lit(label, "?"); return; }
        pe2_utf16_to_utf8(p + 2, units, label);
        if (label->len > 256) label->len = 256;
    } else {
        *has_id = 1;
        *id_out = name_field;
        buf_ch(label, '#'); buf_dec(label, name_field);
    }
}

static void pe2_res_dir(PeResCtx *c, uint32_t dir_rel, int depth,
                        Buf *type_s, int has_tid, uint32_t tid,
                        Buf *name_s, int has_nid, uint32_t nid,
                        Buf *lang_s, int has_lid, uint32_t lid)
{
    if (depth > 3 || c->visited > 512)
        return;
    const uint8_t *dh = NULL;
    if (!pe2_res_rel_ptr(c, dir_rel, 16, &dh))
        return;
    c->visited++;
    uint16_t named = rex_rd16(dh + 12);
    uint16_t ids = rex_rd16(dh + 14);
    uint32_t total = (uint32_t)named + ids;
    if (total > 1024) total = 1024;
    for (uint32_t i = 0; i < total; ++i) {
        const uint8_t *ep = NULL;
        if (!pe2_res_rel_ptr(c, dir_rel + 16 + i * 8, 8, &ep))
            break;
        uint32_t name_field = rex_rd32(ep);
        uint32_t off_field = rex_rd32(ep + 4);
        Buf nbuf = {0}, tbuf = {0}, lbuf = {0};
        int nh = has_nid, th = has_tid, lh = has_lid;
        uint32_t nid2 = nid, tid2 = tid, lid2 = lid;
        Buf *labelp = NULL;
        if (off_field & 0x80000000u) {
            uint32_t child = off_field & 0x7fffffff;
            if (depth == 0) {
                pe2_res_emit_name(c, name_field, &nbuf, &nh, &nid2);
                if (nh) {
                    const char *kn = pe2_res_type_name(nid2);
                    if (kn) { buf_reset(&nbuf); buf_lit(&nbuf, kn); }
                }
                pe2_res_dir(c, child, depth + 1, &nbuf, nh, nid2,
                            name_s, has_nid, nid,
                            lang_s, has_lid, lid);
            } else if (depth == 1) {
                pe2_res_emit_name(c, name_field, &nbuf, &nh, &nid2);
                pe2_res_dir(c, child, depth + 1, type_s, has_tid, tid,
                            &nbuf, nh, nid2, lang_s, has_lid, lid);
            } else {
                pe2_res_emit_name(c, name_field, &nbuf, &nh, &nid2);
                pe2_res_dir(c, child, depth + 1, type_s, has_tid, tid,
                            name_s, has_nid, nid, &nbuf, nh, nid2);
            }
        } else {
            if (depth == 0) {
                pe2_res_emit_name(c, name_field, &nbuf, &nh, &nid2);
                if (nh) {
                    const char *kn = pe2_res_type_name(nid2);
                    if (kn) { buf_reset(&nbuf); buf_lit(&nbuf, kn); }
                }
                buf_reset(&tbuf);
                buf_put(&tbuf, nbuf.data ? nbuf.data : (const uint8_t *)"", nbuf.len);
                pe2_res_emit_data(c, &tbuf, nh, nid2, name_s, has_nid, nid,
                                  lang_s, has_lid, lid, off_field);
            } else if (depth == 1) {
                pe2_res_emit_name(c, name_field, &nbuf, &nh, &nid2);
                buf_reset(&lbuf);
                buf_lit(&lbuf, "#0");
                pe2_res_emit_data(c, type_s, has_tid, tid, &nbuf, nh, nid2,
                                  &lbuf, 1, 0, off_field);
            } else {
                pe2_res_emit_name(c, name_field, &nbuf, &nh, &nid2);
                buf_reset(&lbuf);
                buf_put(&lbuf, nbuf.data ? nbuf.data : (const uint8_t *)"", nbuf.len);
                pe2_res_emit_data(c, type_s, has_tid, tid, name_s, has_nid, nid,
                                  &lbuf, nh, nid2, off_field);
            }
        }
        free(nbuf.data); free(tbuf.data); free(lbuf.data);
        (void)labelp;
    }
    (void)depth;
}

static void pe_emit_resources(Buf *out, const PeMeta *m, uint64_t limit, int *f)
{
    PeResCtx c;
    memset(&c, 0, sizeof c);
    c.m = m;
    c.out = out;
    c.limit = limit ? limit : 256;
    if (c.limit > 256) c.limit = 256; /* resource page bound */
    c.first = 1;
    uint32_t rva = 0, size = 0;
    int have_dir = 0;
    if (m->ndirs > 2 && m->dirs[2][0] && m->dirs[2][1]) {
        uint64_t off = 0, avail = 0;
        if (pe_rva_to_offset_local(m->map, m->sz, m->secoff, m->nsecs,
                                   m->dirs[2][0], &off, &avail)) {
            have_dir = 1;
            c.base_rva = m->dirs[2][0];
            c.base_size = m->dirs[2][1] < avail ? m->dirs[2][1] : (uint32_t)avail;
            c.base_off = off;
        }
    }
    buf_key(out, "resource_items", f);
    buf_ch(out, '[');
    if (have_dir) {
        Buf empty = {0};
        pe2_res_dir(&c, 0, 0, &empty, 0, 0, &empty, 0, 0, &empty, 0, 0);
        free(empty.data);
    }
    buf_ch(out, ']');
    buf_dec_field(out, "resources_total", c.total, f);
    buf_bool_field(out, "resources_truncated", c.trunc, f);

    buf_key(out, "version_info", f);
    if (c.have_ver && c.ver_ptr && c.ver_len >= 6) {
        PeVers v;
        memset(&v, 0, sizeof v);
        pe2_ver_parse_node(&v, c.ver_ptr, c.ver_len, 0, 0, 0, NULL);
        if (v.present) {
            buf_ch(out, '{');
            int vf = 1;
            if (v.has_fixed) {
                buf_str_field(out, "file_version",
                              (const uint8_t *)v.file_version,
                              strlen(v.file_version), &vf);
                buf_str_field(out, "product_version",
                              (const uint8_t *)v.product_version,
                              strlen(v.product_version), &vf);
                buf_hex_field(out, "file_flags_mask", v.file_flags_mask, &vf);
                buf_hex_field(out, "file_flags", v.file_flags, &vf);
                buf_hex_field(out, "file_os", v.file_os, &vf);
                buf_dec_field(out, "file_type", v.file_type, &vf);
                buf_dec_field(out, "file_subtype", v.file_subtype, &vf);
                buf_hex_field(out, "file_date", v.file_date, &vf);
            }
            buf_key(out, "strings", &vf);
            buf_ch(out, '[');
            for (size_t i = 0; i < v.nstr; ++i) {
                if (i) buf_ch(out, ',');
                buf_ch(out, '{');
                int sf = 1;
                buf_str_field(out, "key", (const uint8_t *)v.key[i],
                              strlen(v.key[i]), &sf);
                buf_str_field(out, "value", (const uint8_t *)v.val[i],
                              strlen(v.val[i]), &sf);
                buf_ch(out, '}');
            }
            buf_ch(out, ']');
            buf_key(out, "translations", &vf);
            buf_ch(out, '[');
            for (size_t i = 0; i < v.ntrans; ++i) {
                if (i) buf_ch(out, ',');
                buf_ch(out, '{');
                int tf = 1;
                char tl[16], tc[16];
                snprintf(tl, sizeof tl, "0x%04x", v.trans_lang[i]);
                snprintf(tc, sizeof tc, "0x%04x", v.trans_cp[i]);
                buf_hex_field(out, "language", v.trans_lang[i], &tf);
                buf_hex_field(out, "codepage", v.trans_cp[i], &tf);
                buf_ch(out, '}');
            }
            buf_ch(out, ']');
            buf_ch(out, '}');
        } else {
            buf_lit(out, "null");
        }
    } else {
        buf_lit(out, "null");
    }

    buf_key(out, "manifest", f);
    if (c.have_manifest && c.manifest_ptr && c.manifest_len) {
        /* UTF-16LE BOM or UTF-8 BOM aware text preview. */
        Buf text = {0};
        const uint8_t *mp = c.manifest_ptr;
        size_t ml = c.manifest_len;
        if (ml >= 2 && mp[0] == 0xff && mp[1] == 0xfe) {
            pe2_utf16_to_utf8(mp + 2, (ml - 2) / 2, &text);
        } else {
            if (ml >= 3 && mp[0] == 0xef && mp[1] == 0xbb && mp[2] == 0xbf) {
                mp += 3; ml -= 3;
            }
            size_t lim = ml < 4096 ? ml : 4096;
            buf_put(&text, mp, lim);
        }
        int tr = c.manifest_len > 4096 || text.len > 4096;
        if (text.len > 4096) text.len = 4096;
        char level[64], ui[32], aname[256], aver[64];
        pe2_find_attr(text.data ? text.data : (const uint8_t *)"", text.len,
                      "requestedExecutionLevel", "level", level, sizeof level);
        pe2_find_attr(text.data ? text.data : (const uint8_t *)"", text.len,
                      "requestedExecutionLevel", "uiAccess", ui, sizeof ui);
        pe2_find_attr(text.data ? text.data : (const uint8_t *)"", text.len,
                      "assemblyIdentity", "name", aname, sizeof aname);
        pe2_find_attr(text.data ? text.data : (const uint8_t *)"", text.len,
                      "assemblyIdentity", "version", aver, sizeof aver);
        buf_ch(out, '{');
        int mf = 1;
        buf_hex_field(out, "size", c.manifest_len, &mf);
        buf_bool_field(out, "truncated", tr, &mf);
        buf_key(out, "text", &mf);
        buf_json_str(out, text.data ? text.data : (const uint8_t *)"", text.len);
        if (level[0])
            buf_str_field(out, "requested_execution_level",
                          (const uint8_t *)level, strlen(level), &mf);
        if (ui[0])
            buf_str_field(out, "ui_access", (const uint8_t *)ui, strlen(ui), &mf);
        if (aname[0])
            buf_str_field(out, "assembly_name", (const uint8_t *)aname,
                          strlen(aname), &mf);
        if (aver[0])
            buf_str_field(out, "assembly_version", (const uint8_t *)aver,
                          strlen(aver), &mf);
        buf_ch(out, '}');
        free(text.data);
    } else {
        buf_lit(out, "null");
    }
}

/* Delay-load import descriptors (data directory 13). */
static void pe2_thunk_list(const PeMeta *m, uint32_t thunk_rva, uint32_t iat_rva,
                           Buf *out, uint64_t *total, uint64_t *emitted,
                           uint64_t limit, int *trunc, int *first, const Buf *dll)
{
    uint32_t stride = m->plus ? 8 : 4;
    for (uint32_t ti = 0; ti < 65536; ++ti) {
        uint64_t toff = 0, tavail = 0;
        if (thunk_rva > UINT32_MAX - ti * stride)
            break;
        uint32_t tr = thunk_rva + ti * stride;
        if (!pe_rva_to_offset_local(m->map, m->sz, m->secoff, m->nsecs,
                                    tr, &toff, &tavail) || tavail < stride)
            break;
        uint64_t entry = stride == 4 ? rex_rd32(m->map + toff)
                                     : rex_rd64(m->map + toff);
        if (!entry) break;
        int is_ord = stride == 4 ? (entry & 0x80000000u) != 0
                                 : (entry >> 63) != 0;
        const uint8_t *fn = NULL;
        size_t fnl = 0;
        uint32_t hint = 0, ord = 0;
        if (is_ord) ord = (uint32_t)(entry & 0xffff);
        else {
            uint64_t noff = 0, navail = 0;
            uint32_t nrva = (uint32_t)entry;
            if (pe_rva_to_offset_local(m->map, m->sz, m->secoff, m->nsecs,
                                       nrva, &noff, &navail) && navail >= 3) {
                hint = rex_rd16(m->map + noff);
                str_at(m->map, m->sz, noff + 2, &fn, &fnl);
                if (fnl > 512) fnl = 512;
            } else fn = (const uint8_t *)"";
        }
        (*total)++;
        if (*emitted >= limit) { *trunc = 1; continue; }
        if (!*first) buf_ch(out, ',');
        *first = 0;
        (*emitted)++;
        buf_ch(out, '{');
        int ef = 1;
        buf_str_field(out, "dll", dll->data ? dll->data : (const uint8_t *)"",
                      dll->len, &ef);
        if (is_ord) buf_dec_field(out, "ordinal", ord, &ef);
        else {
            buf_dec_field(out, "hint", hint, &ef);
            buf_str_field(out, "name", fn ? fn : (const uint8_t *)"", fnl, &ef);
        }
        buf_hex_field(out, "int_rva", tr, &ef);
        buf_hex_field(out, "iat_rva", iat_rva + ti * stride, &ef);
        buf_hex_field(out, "iat_va", m->image_base + iat_rva + (uint64_t)ti * stride, &ef);
        buf_ch(out, '}');
    }
}

static void pe_emit_delay_imports(Buf *out, const PeMeta *m, uint64_t limit, int *f)
{
    buf_key(out, "delay_import_items", f);
    buf_ch(out, '[');
    int first = 1;
    uint64_t total = 0, emitted = 0;
    int trunc = 0;
    if (m->ndirs > 13 && m->dirs[13][0] && m->dirs[13][1]) {
        uint32_t base_rva = m->dirs[13][0];
        for (uint32_t di = 0; di < 256; ++di) {
            uint64_t doff = 0, davail = 0;
            if (base_rva > UINT32_MAX - di * 32
                || !pe_rva_to_offset_local(m->map, m->sz, m->secoff, m->nsecs,
                                           base_rva + di * 32, &doff, &davail)
                || davail < 32)
                break;
            const uint8_t *d = m->map + doff;
            uint32_t attrs = rex_rd32(d);
            uint32_t dll_rva = rex_rd32(d + 4);
            uint32_t iat_rva = rex_rd32(d + 12);
            uint32_t int_rva = rex_rd32(d + 16);
            if (!attrs && !dll_rva && !iat_rva && !int_rva)
                break;
            uint32_t thunk_rva = int_rva ? int_rva : iat_rva;
            if (!dll_rva || !thunk_rva) continue;
            const uint8_t *dll = NULL;
            size_t dl = 0;
            if (!pe2_rva_ptr(m, dll_rva, 1, &dll, NULL, NULL))
                continue;
            uint64_t doff2 = 0, davail2 = 0;
            if (!pe_rva_to_offset_local(m->map, m->sz, m->secoff, m->nsecs,
                                        dll_rva, &doff2, &davail2))
                continue;
            str_at(m->map, m->sz, doff2, &dll, &dl);
            if (dl > 512) dl = 512;
            Buf db = {0};
            buf_put(&db, dll ? dll : (const uint8_t *)"", dl);
            pe2_thunk_list(m, thunk_rva, iat_rva, out, &total, &emitted,
                           limit, &trunc, &first, &db);
            free(db.data);
        }
    }
    buf_ch(out, ']');
    buf_dec_field(out, "delay_imports_total", total, f);
    buf_bool_field(out, "delay_imports_truncated", trunc, f);
}

/* Load configuration directory (10). */
static uint32_t pe2_ld_u32(const uint8_t *p, size_t lim, size_t off)
{
    return off + 4 <= lim ? rex_rd32(p + off) : 0;
}
static uint64_t pe2_ld_u64(const uint8_t *p, size_t lim, size_t off)
{
    return off + 8 <= lim ? rex_rd64(p + off) : 0;
}
static uint64_t pe2_ld_ptr(const uint8_t *p, size_t lim, size_t off, int plus)
{
    return plus ? pe2_ld_u64(p, lim, off)
                : (off + 4 <= lim ? rex_rd32(p + off) : 0);
}

static void pe_emit_load_config(Buf *out, const PeMeta *m, int *f)
{
    buf_key(out, "load_config", f);
    uint32_t rva = 0, size = 0;
    const uint8_t *p = NULL;
    uint64_t off = 0, avail = 0;
    if (m->ndirs <= 10 || !m->dirs[10][0] || !m->dirs[10][1]
        || !pe_rva_to_offset_local(m->map, m->sz, m->secoff, m->nsecs,
                                   m->dirs[10][0], &off, &avail)) {
        buf_lit(out, "null");
        return;
    }
    rva = m->dirs[10][0];
    size = m->dirs[10][1];
    p = m->map + off;
    size_t lim = avail < size ? (size_t)avail : (size_t)size;
    if (lim > 1024) lim = 1024;
    if (lim < 4) { buf_lit(out, "null"); return; }
    uint32_t declared = rex_rd32(p);
    if (declared && declared < lim) lim = declared;
    buf_ch(out, '{');
    int lf = 1;
    buf_bool_field(out, "present", 1, &lf);
    buf_hex_field(out, "rva", rva, &lf);
    buf_dec_field(out, "size", declared, &lf);
    buf_hex_field(out, "timestamp", pe2_ld_u32(p, lim, 4), &lf);
    buf_dec_field(out, "major_version", lim >= 10 ? rex_rd16(p + 8) : 0, &lf);
    buf_dec_field(out, "minor_version", lim >= 12 ? rex_rd16(p + 10) : 0, &lf);
    buf_hex_field(out, "global_flags_clear", pe2_ld_u32(p, lim, 12), &lf);
    buf_hex_field(out, "global_flags_set", pe2_ld_u32(p, lim, 16), &lf);
    buf_hex_field(out, "critical_section_timeout", pe2_ld_u32(p, lim, 20), &lf);
    size_t o_cookie, o_seht, o_sehc, o_gcheck, o_gdisp, o_gft, o_gfc, o_gflags;
    size_t o_at_table, o_at_count, o_lj_table, o_lj_count, o_dyn;
    size_t o_rf_fail, o_rf_verify, o_hot, o_eh_table, o_eh_count;
    size_t o_xfg_check, o_xfg_disp, o_memcpy, o_dyn_off;
    if (m->plus) {
        o_cookie = 88; o_seht = 96; o_sehc = 104;
        o_gcheck = 112; o_gdisp = 120; o_gft = 128; o_gfc = 136; o_gflags = 144;
        o_at_table = 160; o_at_count = 168; o_lj_table = 176; o_lj_count = 184;
        o_dyn = 192; o_rf_fail = 208; o_dyn_off = 224;
        o_rf_verify = 232; o_hot = 240; o_eh_table = 264; o_eh_count = 272;
        o_xfg_check = 280; o_xfg_disp = 288; o_memcpy = 312;
    } else {
        o_cookie = 60; o_seht = 64; o_sehc = 68;
        o_gcheck = 72; o_gdisp = 76; o_gft = 80; o_gfc = 84; o_gflags = 88;
        o_at_table = 104; o_at_count = 108; o_lj_table = 112; o_lj_count = 116;
        o_dyn = 120; o_rf_fail = 128; o_dyn_off = 136;
        o_rf_verify = 144; o_hot = 148; o_eh_table = 164; o_eh_count = 168;
        o_xfg_check = 172; o_xfg_disp = 176; o_memcpy = 188;
    }
    if (lim >= (m->plus ? 152u : 96u)) {
        buf_hex_field(out, "security_cookie", pe2_ld_ptr(p, lim, o_cookie, m->plus), &lf);
        buf_hex_field(out, "seh_handler_table", pe2_ld_ptr(p, lim, o_seht, m->plus), &lf);
        buf_hex_field(out, "seh_handler_count", pe2_ld_ptr(p, lim, o_sehc, m->plus), &lf);
        buf_hex_field(out, "guard_cf_check", pe2_ld_ptr(p, lim, o_gcheck, m->plus), &lf);
        buf_hex_field(out, "guard_cf_dispatch", pe2_ld_ptr(p, lim, o_gdisp, m->plus), &lf);
        buf_hex_field(out, "guard_cf_function_table", pe2_ld_ptr(p, lim, o_gft, m->plus), &lf);
        buf_hex_field(out, "guard_cf_function_count", pe2_ld_ptr(p, lim, o_gfc, m->plus), &lf);
        uint32_t gf = pe2_ld_u32(p, lim, o_gflags);
        buf_hex_field(out, "guard_flags", gf, &lf);
        buf_key(out, "guard_flags_names", &lf);
        buf_ch(out, '[');
        int gf_first = 1;
        static const struct { uint32_t bit; const char *name; } gfn[] = {
            { 0x00000100, "cf_instrumented" }, { 0x00000200, "cfw_instrumented" },
            { 0x00000400, "cf_function_table_present" },
            { 0x00000800, "security_cookie_unused" },
            { 0x00001000, "protect_delayload_iat" },
            { 0x00002000, "delayload_iat_own_section" },
            { 0x00004000, "cf_export_suppression_info" },
            { 0x00008000, "cf_enable_export_suppression" },
            { 0x00010000, "cf_longjump_table_present" },
            { 0x00020000, "rf_instrumented" }, { 0x00040000, "rf_enable" },
            { 0x00080000, "rf_strict" }, { 0x00100000, "retpoline_present" },
            { 0x00400000, "eh_continuation_table_present" },
            { 0x00800000, "xfg_enabled" }, { 0x01000000, "castguard_present" },
            { 0x02000000, "memcpy_present" },
        };
        for (size_t gi = 0; gi < sizeof gfn / sizeof gfn[0]; ++gi) {
            if (!(gf & gfn[gi].bit)) continue;
            if (!gf_first) buf_ch(out, ',');
            gf_first = 0;
            buf_json_cstr(out, gfn[gi].name, strlen(gfn[gi].name));
        }
        buf_ch(out, ']');
    }
    if (lim >= o_at_table + 4) {
        buf_hex_field(out, "guard_address_taken_iat_table",
                      pe2_ld_ptr(p, lim, o_at_table, m->plus), &lf);
        buf_hex_field(out, "guard_address_taken_iat_count",
                      pe2_ld_ptr(p, lim, o_at_count, m->plus), &lf);
        buf_hex_field(out, "guard_long_jump_target_table",
                      pe2_ld_ptr(p, lim, o_lj_table, m->plus), &lf);
        buf_hex_field(out, "guard_long_jump_target_count",
                      pe2_ld_ptr(p, lim, o_lj_count, m->plus), &lf);
        buf_hex_field(out, "dynamic_value_reloc_table",
                      pe2_ld_ptr(p, lim, o_dyn, m->plus), &lf);
        buf_hex_field(out, "dynamic_value_reloc_offset",
                      pe2_ld_u32(p, lim, o_dyn_off), &lf);
        buf_hex_field(out, "guard_rf_failure_routine",
                      pe2_ld_ptr(p, lim, o_rf_fail, m->plus), &lf);
        buf_hex_field(out, "guard_rf_verify_stack_pointer",
                      pe2_ld_ptr(p, lim, o_rf_verify, m->plus), &lf);
        buf_hex_field(out, "hotpatch_table_offset",
                      pe2_ld_u32(p, lim, o_hot), &lf);
        buf_hex_field(out, "guard_eh_continuation_table",
                      pe2_ld_ptr(p, lim, o_eh_table, m->plus), &lf);
        buf_hex_field(out, "guard_eh_continuation_count",
                      pe2_ld_ptr(p, lim, o_eh_count, m->plus), &lf);
        buf_hex_field(out, "guard_xfg_check",
                      pe2_ld_ptr(p, lim, o_xfg_check, m->plus), &lf);
        buf_hex_field(out, "guard_xfg_dispatch",
                      pe2_ld_ptr(p, lim, o_xfg_disp, m->plus), &lf);
        buf_hex_field(out, "guard_memcpy",
                      pe2_ld_ptr(p, lim, o_memcpy, m->plus), &lf);
    }
    buf_ch(out, '}');
}

/* Debug directory items (all entries, bounded 64). */
static void pe_emit_debug_items(Buf *out, const PeMeta *m, int *f)
{
    buf_key(out, "debug_items", f);
    buf_ch(out, '[');
    int first = 1;
    if (m->ndirs > 6 && m->dirs[6][0] && m->dirs[6][1]) {
        uint32_t dir_rva = m->dirs[6][0];
        uint64_t doff = 0, davail = 0;
        if (pe_rva_to_offset_local(m->map, m->sz, m->secoff, m->nsecs,
                                   dir_rva, &doff, &davail)) {
            uint64_t dbg_bytes = m->dirs[6][1] < davail ? m->dirs[6][1] : davail;
            uint32_t entries = (uint32_t)(dbg_bytes / 28);
            if (entries > 64) entries = 64;
            for (uint32_t i = 0; i < entries; ++i) {
                const uint8_t *de = m->map + doff + i * 28;
                uint32_t dtype = rex_rd32(de + 12);
                uint32_t dsize = rex_rd32(de + 16);
                uint32_t draw = rex_rd32(de + 20);
                uint32_t dptr = rex_rd32(de + 24);
                uint64_t data_off = 0, data_avail = 0;
                int have_data = 0;
                if (draw) {
                    if (pe_rva_to_offset_local(m->map, m->sz, m->secoff, m->nsecs,
                                               draw, &data_off, &data_avail))
                        have_data = 1;
                } else if (dptr <= m->sz) {
                    data_off = dptr;
                    data_avail = m->sz - dptr;
                    have_data = 1;
                }
                if (!first) buf_ch(out, ',');
                first = 0;
                buf_ch(out, '{');
                int xf = 1;
                buf_hex_field(out, "characteristics", rex_rd32(de), &xf);
                buf_hex_field(out, "timestamp", rex_rd32(de + 4), &xf);
                buf_dec_field(out, "major_version", rex_rd16(de + 8), &xf);
                buf_dec_field(out, "minor_version", rex_rd16(de + 10), &xf);
                buf_dec_field(out, "type", dtype, &xf);
                buf_str_field(out, "type_name",
                              (const uint8_t *)pe2_debug_type_name(dtype),
                              strlen(pe2_debug_type_name(dtype)), &xf);
                buf_hex_field(out, "size", dsize, &xf);
                buf_hex_field(out, "address_of_raw_data", draw, &xf);
                buf_hex_field(out, "pointer_to_raw_data", dptr, &xf);
                if (have_data) buf_hex_field(out, "data_offset", data_off, &xf);
                if (have_data && dsize && data_avail >= 24 && dtype == 2) {
                    const uint8_t *cv = m->map + data_off;
                    if (memcmp(cv, "RSDS", 4) == 0) {
                        static const char hx[] = "0123456789abcdef";
                        char guid[40] = {0};
                        int gp = 0;
                        for (int b = 0; b < 16; ++b) {
                            guid[gp++] = hx[cv[4 + b] >> 4];
                            guid[gp++] = hx[cv[4 + b] & 15];
                        }
                        guid[gp] = 0;
                        buf_str_field(out, "guid", (const uint8_t *)guid,
                                      strlen(guid), &xf);
                        buf_dec_field(out, "age", rex_rd32(cv + 20), &xf);
                        size_t offs = 24;
                        size_t lim = dsize < data_avail ? dsize : (size_t)data_avail;
                        while (offs < lim && cv[offs]) offs++;
                        if (offs > 24 && offs < lim)
                            buf_str_field(out, "pdb", cv + 24, offs - 24, &xf);
                        if (lim > 24 && memcmp(cv + 24, "MPDB", 4) == 0)
                            buf_bool_field(out, "embedded_pdb", 1, &xf);
                    } else if (memcmp(cv, "NB10", 4) == 0) {
                        buf_dec_field(out, "age", rex_rd32(cv + 12), &xf);
                        size_t offs = 16;
                        size_t lim = dsize < data_avail ? dsize : (size_t)data_avail;
                        while (offs < lim && cv[offs]) offs++;
                        if (offs > 16 && offs < lim)
                            buf_str_field(out, "pdb", cv + 16, offs - 16, &xf);
                    }
                }
                if (have_data && dsize && data_avail >= 4 && dtype == 16) {
                    size_t n = dsize < data_avail ? dsize : (size_t)data_avail;
                    if (n > 64) n = 64;
                    buf_key(out, "hash_hex", &xf);
                    buf_ch(out, '"');
                    static const char hx[] = "0123456789abcdef";
                    for (size_t k = 0; k < n; ++k) {
                        uint8_t b = m->map[data_off + k];
                        buf_ch(out, hx[b >> 4]); buf_ch(out, hx[b & 15]);
                    }
                    buf_ch(out, '"');
                }
                if (have_data && dsize && data_avail >= 4 && dtype == 20) {
                    const uint8_t *cv = m->map + data_off;
                    if (memcmp(cv, "MPDB", 4) == 0 || memcmp(cv, "BSJB", 4) == 0)
                        buf_bool_field(out, "embedded_pdb", 1, &xf);
                }
                buf_ch(out, '}');
            }
        }
    }
    buf_ch(out, ']');
}

/* x64 RUNTIME_FUNCTION exception directory items (bounded page). */
static void pe_emit_exception_items(Buf *out, const PeMeta *m, uint64_t limit, int *f)
{
    buf_key(out, "exception_items", f);
    buf_ch(out, '[');
    uint64_t total = 0, emitted = 0;
    int trunc = 0, first = 1;
    if (m->plus && m->ndirs > 3 && m->dirs[3][0] && m->dirs[3][1]) {
        uint32_t rva = m->dirs[3][0], sz = m->dirs[3][1];
        uint64_t off = 0, avail = 0;
        if (pe_rva_to_offset_local(m->map, m->sz, m->secoff, m->nsecs,
                                   rva, &off, &avail)) {
            uint64_t cap = sz < avail ? sz : avail;
            uint64_t n = cap / 12;
            if (n > 262144) n = 262144;
            total = n;
            uint64_t el = limit ? limit : 256;
            if (el > 512) el = 512;
            for (uint64_t i = 0; i < n; ++i) {
                const uint8_t *rf = m->map + off + i * 12;
                uint32_t begin = rex_rd32(rf);
                uint32_t end = rex_rd32(rf + 4);
                uint32_t uw = rex_rd32(rf + 8);
                if (emitted >= el) { trunc = 1; continue; }
                if (!first) buf_ch(out, ',');
                first = 0;
                emitted++;
                buf_ch(out, '{');
                int xf = 1;
                buf_hex_field(out, "begin_rva", begin, &xf);
                buf_hex_field(out, "end_rva", end, &xf);
                buf_hex_field(out, "begin_va", m->image_base + begin, &xf);
                buf_hex_field(out, "end_va", m->image_base + end, &xf);
                buf_hex_field(out, "unwind_rva", uw, &xf);
                const uint8_t *ui = NULL;
                uint64_t uoff = 0, uavail = 0;
                if (uw && pe_rva_to_offset_local(m->map, m->sz, m->secoff,
                                                  m->nsecs, uw, &uoff, &uavail)
                    && uavail >= 4) {
                    ui = m->map + uoff;
                    uint8_t b0 = ui[0], b1 = ui[1], b2 = ui[2], b3 = ui[3];
                    uint8_t ver = b0 & 7u;
                    uint8_t flags = b0 >> 3;
                    buf_dec_field(out, "unwind_version", ver, &xf);
                    buf_dec_field(out, "unwind_flags", flags, &xf);
                    buf_dec_field(out, "prolog_size", b1, &xf);
                    buf_dec_field(out, "unwind_code_count", b2, &xf);
                    buf_dec_field(out, "frame_register", b3 & 0xf, &xf);
                    buf_dec_field(out, "frame_offset", (uint32_t)(b3 >> 4) * 16, &xf);
                    size_t codes_bytes = (size_t)((b2 + 1) & ~1u) * 2;
                    if (4 + codes_bytes <= uavail && (flags & 3)) {
                        size_t ho = 4 + codes_bytes;
                        if (ho + 4 <= uavail)
                            buf_hex_field(out, "handler_rva", rex_rd32(ui + ho), &xf);
                    }
                    if (flags & 4) {
                        buf_bool_field(out, "chained", 1, &xf);
                        size_t co = 4 + codes_bytes;
                        if (co + 12 <= uavail) {
                            buf_hex_field(out, "chain_begin_rva", rex_rd32(ui + co), &xf);
                            buf_hex_field(out, "chain_end_rva", rex_rd32(ui + co + 4), &xf);
                            buf_hex_field(out, "chain_unwind_rva", rex_rd32(ui + co + 8), &xf);
                        }
                    }
                }
                buf_ch(out, '}');
            }
        }
    }
    buf_ch(out, ']');
    buf_dec_field(out, "exceptions_total", total, f);
    buf_bool_field(out, "exceptions_truncated", trunc, f);
}

/* Authenticode certificate table summary (file-offset based data directory). */
static void pe_emit_security(Buf *out, const PeMeta *m, int *f)
{
    buf_key(out, "security", f);
    buf_ch(out, '{');
    int sf = 1;
    uint32_t off0 = 0, sz = 0;
    int present = m->ndirs > 4 && m->dirs[4][0] && m->dirs[4][1];
    if (present) { off0 = m->dirs[4][0]; sz = m->dirs[4][1]; }
    buf_bool_field(out, "present", present, &sf);
    if (!present) { buf_ch(out, '}'); return; }
    buf_hex_field(out, "offset", off0, &sf);
    buf_hex_field(out, "size", sz, &sf);
    buf_key(out, "certificates", &sf);
    buf_ch(out, '[');
    uint64_t pos = off0;
    uint64_t end = (uint64_t)off0 + sz;
    if (end > m->sz) end = m->sz;
    size_t n = 0;
    while (pos + 8 <= end && n < 16) {
        const uint8_t *p = m->map + pos;
        uint32_t len = rex_rd32(p);
        uint16_t rev = rex_rd16(p + 4);
        uint16_t type = rex_rd16(p + 6);
        if (len < 8 || pos + len > end) break;
        if (n) buf_ch(out, ',');
        n++;
        buf_ch(out, '{');
        int cf = 1;
        buf_hex_field(out, "offset", pos, &cf);
        buf_hex_field(out, "length", len, &cf);
        buf_dec_field(out, "revision", rev, &cf);
        buf_dec_field(out, "type", type, &cf);
        const char *tn = type == 1 ? "x509" : type == 2 ? "pkcs7" :
                         type == 3 ? "reserved" : type == 4 ? "ts_stack" : "other";
        buf_str_field(out, "type_name", (const uint8_t *)tn, strlen(tn), &cf);
        const uint8_t *cert = p + 8;
        size_t clen = len - 8;
        static const uint8_t oid[] = { 0x06, 0x09, 0x2a, 0x86, 0x48,
                                       0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02 };
        int signed_data = 0;
        for (size_t k = 0; k + sizeof oid <= clen; ++k)
            if (memcmp(cert + k, oid, sizeof oid) == 0) { signed_data = 1; break; }
        if (signed_data) buf_bool_field(out, "pkcs7_signed_data", 1, &cf);
        /* Extract printable CN-like strings for quick signer inspection. */
        buf_key(out, "strings", &cf);
        buf_ch(out, '[');
        int st_first = 1, sn = 0;
        for (size_t k = 0; k < clen && sn < 4; ) {
            if (cert[k] >= 32 && cert[k] < 127) {
                size_t s = k;
                while (k < clen && cert[k] >= 32 && cert[k] < 127) k++;
                if (k - s >= 4 && k - s <= 80) {
                    if (!st_first) buf_ch(out, ',');
                    st_first = 0; sn++;
                    buf_json_str(out, cert + s, k - s);
                }
            } else k++;
        }
        buf_ch(out, ']');
        buf_ch(out, '}');
        pos += ((uint64_t)len + 7) & ~(uint64_t)7;
    }
    buf_ch(out, ']');
    buf_dec_field(out, "certificate_count", n, &sf);
    buf_ch(out, '}');
}

static void pe_emit_tls_directory(Buf *out, const PeMeta *m, int *f)
{
    buf_key(out, "tls", f);
    uint32_t rva = 0, size = 0;
    if (m->ndirs <= 9 || !m->dirs[9][0] || !m->dirs[9][1]) {
        buf_lit(out, "null");
        return;
    }
    rva = m->dirs[9][0]; size = m->dirs[9][1];
    uint64_t off = 0, avail = 0;
    if (!pe_rva_to_offset_local(m->map, m->sz, m->secoff, m->nsecs,
                                rva, &off, &avail)) {
        buf_lit(out, "null");
        return;
    }
    const uint8_t *p = m->map + off;
    size_t lim = avail < size ? (size_t)avail : (size_t)size;
    buf_ch(out, '{');
    int tf = 1;
    if (m->plus) {
        if (lim >= 40) {
            buf_hex_field(out, "start_raw_data", rex_rd64(p), &tf);
            buf_hex_field(out, "end_raw_data", rex_rd64(p + 8), &tf);
            buf_hex_field(out, "address_of_index", rex_rd64(p + 16), &tf);
            buf_hex_field(out, "address_of_callbacks", rex_rd64(p + 24), &tf);
            buf_hex_field(out, "size_of_zero_fill", rex_rd32(p + 32), &tf);
            buf_hex_field(out, "characteristics", rex_rd32(p + 36), &tf);
        }
    } else if (lim >= 24) {
        buf_hex_field(out, "start_raw_data", rex_rd32(p), &tf);
        buf_hex_field(out, "end_raw_data", rex_rd32(p + 4), &tf);
        buf_hex_field(out, "address_of_index", rex_rd32(p + 8), &tf);
        buf_hex_field(out, "address_of_callbacks", rex_rd32(p + 12), &tf);
        buf_hex_field(out, "size_of_zero_fill", rex_rd32(p + 16), &tf);
        buf_hex_field(out, "characteristics", rex_rd32(p + 20), &tf);
    }
    buf_hex_field(out, "directory_rva", rva, &tf);
    buf_hex_field(out, "directory_size", size, &tf);
    buf_ch(out, '}');
}
