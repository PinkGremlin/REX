/* Package/container formats: ZIP central directory, APK summary (binary
   AndroidManifest.xml + DEX + native libs + signing indicators), DEX class
   metadata and automatic format detection. */

typedef struct {
    const uint8_t *name;
    size_t name_len;
    uint32_t crc;
    uint64_t csize, usize, local_off;
    uint16_t method, flags;
} ZipEnt;

typedef struct {
    uint64_t cd_off, cd_size;
    uint64_t entries;
    uint64_t eocd_off;
    int zip64;
} ZipDir;

#define ZIP_SCAN_LIMIT 65536u
#define ZIP_NAME_PREVIEW 4096u

static int zip_find_eocd(const uint8_t *map, size_t sz, ZipDir *dir)
{
    memset(dir, 0, sizeof *dir);
    if (!map || sz < 22)
        return 0;
    size_t maxback = sz < 65557 ? sz : 65557;
    int found = 0;
    for (size_t back = 22; back <= maxback; ++back) {
        size_t off = sz - back;
        if (map[off] != 'P' || map[off + 1] != 'K' || map[off + 2] != 5
            || map[off + 3] != 6)
            continue;
        uint16_t comment = rex_rd16(map + off + 20);
        if (off + 22 + comment > sz)
            continue;
        uint64_t cd_size = rex_rd32(map + off + 12);
        uint64_t cd_off = rex_rd32(map + off + 16);
        uint64_t entries = rex_rd16(map + off + 10);
        int need64 = entries == 0xffff || cd_size == 0xffffffffu
                  || cd_off == 0xffffffffu;
        int ok = 1;
        if (need64 && off >= 20) {
            size_t loc = off - 20;
            if (map[loc] == 'P' && map[loc + 1] == 'K' && map[loc + 2] == 6
                && map[loc + 3] == 7) {
                uint64_t z64 = rex_rd64(map + loc + 8);
                if (z64 <= sz && sz - z64 >= 56 && map[z64] == 'P'
                    && map[z64 + 1] == 'K' && map[z64 + 2] == 6
                    && map[z64 + 3] == 6) {
                    entries = rex_rd64(map + z64 + 32);
                    cd_size = rex_rd64(map + z64 + 40);
                    cd_off = rex_rd64(map + z64 + 48);
                    dir->zip64 = 1;
                    need64 = 0;
                }
            }
        }
        if (need64 || cd_off > sz || cd_size > sz - cd_off) {
            ok = 0;
        }
        if (off + 22 + comment != sz)
            ok = 0;
        if (!ok)
            continue;
        dir->cd_off = cd_off;
        dir->cd_size = cd_size;
        dir->entries = entries;
        dir->eocd_off = off;
        found = 1;
        break;
    }
    return found;
}

static uint64_t zip_get64_extra(const uint8_t *extra, size_t elen, uint32_t *need_mask)
{
    size_t p = 0;
    uint64_t val = 0;
    while (p + 4 <= elen) {
        uint16_t id = rex_rd16(extra + p);
        uint16_t sz = rex_rd16(extra + p + 2);
        p += 4;
        if (p + sz > elen)
            break;
        if (id == 0x0001) {
            size_t q = p;
            if ((*need_mask & 8) && q + 8 <= p + sz) {
                val = rex_rd64(extra + q);
                return val;
            }
        }
        p += sz;
    }
    return val;
}

static int zip_next_entry(const uint8_t *map, size_t sz, const ZipDir *dir,
                          uint64_t *pos, ZipEnt *e)
{
    uint64_t end = dir->cd_off + dir->cd_size;
    if (*pos > end || end - *pos < 46)
        return 0;
    const uint8_t *p = map + *pos;
    if (rex_rd32(p) != 0x02014b50)
        return 0;
    uint16_t flags = rex_rd16(p + 8);
    uint16_t method = rex_rd16(p + 10);
    uint32_t crc = rex_rd32(p + 16);
    uint64_t csize = rex_rd32(p + 20);
    uint64_t usize = rex_rd32(p + 24);
    uint16_t nlen = rex_rd16(p + 28);
    uint16_t elen = rex_rd16(p + 30);
    uint16_t clen = rex_rd16(p + 32);
    uint64_t loff = rex_rd32(p + 42);
    uint64_t need = 46ull + nlen + elen + clen;
    if (need > end - *pos)
        return 0;
    const uint8_t *extra = p + 46 + nlen;
    unsigned z64need = 0;
    if (usize == 0xffffffffu) z64need |= 1;
    if (csize == 0xffffffffu) z64need |= 2;
    if (loff == 0xffffffffu) z64need |= 4;
    if (z64need) {
        size_t ep = 0;
        while (ep + 4 <= elen) {
            uint16_t id = rex_rd16(extra + ep);
            uint16_t esz = rex_rd16(extra + ep + 2);
            ep += 4;
            if (ep + esz > elen) break;
            if (id == 0x0001) {
                size_t q = ep;
                if ((z64need & 1) && q + 8 <= ep + esz) { usize = rex_rd64(extra + q); q += 8; }
                if ((z64need & 2) && q + 8 <= ep + esz) { csize = rex_rd64(extra + q); q += 8; }
                if ((z64need & 4) && q + 8 <= ep + esz) { loff = rex_rd64(extra + q); q += 8; }
                break;
            }
            ep += esz;
        }
    }
    e->name = p + 46;
    e->name_len = nlen;
    e->flags = flags;
    e->method = method;
    e->crc = crc;
    e->csize = csize;
    e->usize = usize;
    e->local_off = loff;
    *pos += need;
    return 1;
}

static int zip_extract(const uint8_t *map, size_t sz, const ZipEnt *e,
                       size_t max_out, uint8_t **out, size_t *out_len,
                       int *owned)
{
    *out = NULL;
    *out_len = 0;
    *owned = 0;
    if ((e->flags & 1) || e->local_off > sz || sz - e->local_off < 30)
        return 0;
    const uint8_t *lh = map + e->local_off;
    if (rex_rd32(lh) != 0x04034b50 || (rex_rd16(lh + 6) & 1)
        || rex_rd16(lh + 8) != e->method)
        return 0;
    uint16_t nlen = rex_rd16(lh + 26);
    uint16_t elen = rex_rd16(lh + 28);
    uint64_t doff = e->local_off + 30 + nlen + elen;
    if (doff > sz || e->csize > sz - doff)
        return 0;
    if (e->method == 0) {
        if (e->csize != e->usize || e->csize > max_out)
            return 0;
        *out = (uint8_t *)map + doff;
        *out_len = (size_t)e->csize;
        *owned = 0;
        return 1;
    }
    if (e->method == 8) {
        if (e->usize > max_out)
            return 0;
        uint8_t *buf = NULL;
        size_t blen = 0;
        if (!zip_inflate_raw(map + doff, (size_t)e->csize, &buf, &blen,
                             (size_t)e->usize, max_out))
            return 0;
        *out = buf;
        *out_len = blen;
        *owned = 1;
        return 1;
    }
    return 0;
}

static const char *zip_kind(const uint8_t *name, size_t len)
{
    if ((len >= 4 && memcmp(name + len - 4, ".dex", 4) == 0)
        || (len == 11 && memcmp(name, "classes.dex", 11) == 0))
        return "dex";
    if (len == 19 && memcmp(name, "AndroidManifest.xml", 19) == 0)
        return "android_manifest";
    if (len == 14 && memcmp(name, "resources.arsc", 14) == 0)
        return "resources";
    if (len >= 4 && memcmp(name, "lib/", 4) == 0) {
        for (size_t i = 4; i + 3 <= len; ++i) {
            if (name[i] == '/' && i + 3 < len && name[i + 1] == 'l' && name[i + 2] == 'i'
                && name[i + 3] == 'b' && len >= 4 && memcmp(name + len - 3, ".so", 3) == 0)
                return "native_lib";
        }
        if (len >= 3 && memcmp(name + len - 3, ".so", 3) == 0)
            return "native_lib";
    }
    if (len >= 9 && memcmp(name, "META-INF/", 9) == 0) {
        if (len >= 20 && memcmp(name + len - 11, "MANIFEST.MF", 11) == 0)
            return "signature";
        if ((len >= 4 && memcmp(name + len - 4, ".RSA", 4) == 0)
            || (len >= 4 && memcmp(name + len - 4, ".DSA", 4) == 0)
            || (len >= 3 && memcmp(name + len - 3, ".EC", 3) == 0)
            || (len >= 3 && memcmp(name + len - 3, ".SF", 3) == 0))
            return "signature";
        return "signature_meta";
    }
    if (len >= 6 && memcmp(name + len - 6, ".class", 6) == 0)
        return "class";
    if (len >= 5 && memcmp(name + len - 5, ".wasm", 5) == 0)
        return "wasm";
    if (len >= 3 && memcmp(name + len - 3, ".so", 3) == 0)
        return "native_lib";
    if (len >= 4 && memcmp(name + len - 4, ".xml", 4) == 0)
        return "xml";
    if ((len >= 4 && (memcmp(name + len - 4, ".png", 4) == 0
                      || memcmp(name + len - 4, ".jpg", 4) == 0))
        || (len >= 5 && memcmp(name + len - 5, ".webp", 5) == 0))
        return "image";
    if (len >= 6 && memcmp(name, "assets", 6) == 0)
        return "asset";
    if (len >= 3 && memcmp(name, "res", 3) == 0)
        return "resource";
    return "file";
}

static int zip_detect_format(const uint8_t *map, size_t sz, const ZipDir *dir,
                             int *is_apk, int *is_jar)
{
    *is_apk = *is_jar = 0;
    uint64_t pos = dir->cd_off;
    ZipEnt e;
    int have_manifest = 0, have_dex = 0, have_arsc = 0, have_meta = 0, have_class = 0;
    uint64_t seen = 0;
    while (seen < dir->entries && seen < ZIP_SCAN_LIMIT
           && zip_next_entry(map, sz, dir, &pos, &e)) {
        seen++;
        if (e.name_len == 19 && memcmp(e.name, "AndroidManifest.xml", 19) == 0)
            have_manifest = 1;
        else if (e.name_len == 14 && memcmp(e.name, "resources.arsc", 14) == 0)
            have_arsc = 1;
        else if ((e.name_len >= 4 && memcmp(e.name + e.name_len - 4, ".dex", 4) == 0))
            have_dex = 1;
        else if (e.name_len >= 9 && memcmp(e.name, "META-INF/", 9) == 0)
            have_meta = 1;
        else if (e.name_len >= 6 && memcmp(e.name + e.name_len - 6, ".class", 6) == 0)
            have_class = 1;
    }
    if (have_manifest && (have_dex || have_arsc))
        *is_apk = 1;
    if (have_meta && have_class)
        *is_jar = 1;
    return 1;
}

static void zip_emit_entry_common(Buf *out, const ZipEnt *e)
{
    buf_ch(out, '{');
    int f = 1;
    size_t preview = e->name_len < ZIP_NAME_PREVIEW ? e->name_len : ZIP_NAME_PREVIEW;
    buf_str_field(out, "name", e->name, preview, &f);
    if (preview != e->name_len)
        buf_bool_field(out, "name_truncated", 1, &f);
    buf_key(out, "kind", &f);
    const char *k = zip_kind(e->name, e->name_len);
    buf_json_cstr(out, k, strlen(k));
    buf_dec_field(out, "method", e->method, &f);
    buf_key(out, "method_name", &f);
    const char *mn = e->method == 0 ? "stored" : e->method == 8 ? "deflate" : "other";
    buf_json_cstr(out, mn, strlen(mn));
    buf_hex_field(out, "flags", e->flags, &f);
    buf_hex_field(out, "crc32", e->crc, &f);
    buf_hex_field(out, "compressed_size", e->csize, &f);
    buf_hex_field(out, "uncompressed_size", e->usize, &f);
    buf_hex_field(out, "local_offset", e->local_off, &f);
    buf_bool_field(out, "directory", e->name_len > 0 && e->name[e->name_len - 1] == '/', &f);
    buf_ch(out, '}');
}

static void zip_emit_page(Buf *out, const uint8_t *map, size_t sz, const ZipDir *dir,
                          uint64_t cursor, uint64_t limit, int *f)
{
    buf_dec_field(out, "entries_offset", cursor, f);
    buf_key(out, "items", f);
    buf_ch(out, '[');
    uint64_t pos = dir->cd_off, idx = 0, emitted = 0;
    ZipEnt e;
    const char *reason = "end";
    int more = 0;
    while (idx < dir->entries) {
        if (idx == ZIP_SCAN_LIMIT) {
            reason = "scan_limit";
            break;
        }
        if (!zip_next_entry(map, sz, dir, &pos, &e)) {
            reason = "invalid_directory";
            break;
        }
        if (idx < cursor) {
            idx++;
            continue;
        }
        if (emitted >= limit) {
            more = 1;
            reason = "page_limit";
            break;
        }
        if (emitted) buf_ch(out, ',');
        zip_emit_entry_common(out, &e);
        emitted++;
        idx++;
    }
    buf_ch(out, ']');
    buf_dec_field(out, "entries_emitted", emitted, f);
    buf_bool_field(out, "entries_truncated", idx < dir->entries, f);
    if (more) buf_dec_field(out, "next_cursor", idx, f);
    buf_key(out, "stop_reason", f);
    buf_json_cstr(out, reason, strlen(reason));
}

static int emit_zip_query(Buf *out, const uint8_t *path, size_t path_len,
                          uint64_t cursor, uint64_t limit)
{
    if (limit == 0) limit = 64;
    if (limit > AN_MAX_PAGE) return AN_ERR_ARGS;
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK)
        return rc;
    ZipDir dir;
    if (!zip_find_eocd(map, sz, &dir)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    if (cursor > dir.entries || cursor > ZIP_SCAN_LIMIT) {
        fmt_close_map(map, sz);
        return AN_ERR_CURSOR;
    }
    int is_apk = 0, is_jar = 0;
    zip_detect_format(map, sz, &dir, &is_apk, &is_jar);
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_hex_field(out, "size", sz, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, is_apk ? "APK" : is_jar ? "JAR" : "ZIP",
                  is_apk ? 3 : is_jar ? 3 : 3);
    buf_dec_field(out, "entries_total", dir.entries, &f);
    buf_bool_field(out, "zip64", dir.zip64, &f);
    zip_emit_page(out, map, sz, &dir, cursor, limit, &f);
    buf_ch(out, '}');
    fmt_close_map(map, sz);
    return AN_OK;
}

/* ------------------------------------------------------ Binary AXML */

typedef struct {
    char **str;
    size_t *len;
    uint32_t count;
} AxPool;

typedef struct {
    const char *name;
    size_t name_len;
    int has_exported, exported;
    const char *perm;
    size_t perm_len;
    const char *auth;
    size_t auth_len;
} AxComp;

typedef struct {
    AxPool pool;
    int have_pool;
    const char *package;
    size_t package_len;
    int has_vc;
    uint32_t vc;
    const char *vname;
    size_t vname_len;
    int has_min, has_target, has_compile;
    uint32_t min_sdk, target_sdk, compile_sdk;
    int has_dbg, debuggable;
    int has_backup, allow_backup;
    int has_cleartext, cleartext;
    const char *app_name;
    size_t app_name_len;
    const char *perms[512];
    size_t perm_lens[512];
    size_t nperms;
    int perms_trunc;
    AxComp acts[256], svcs[256], rcvs[256], provs[256];
    size_t nacts, nsvcs, nrcvs, nprovs;
    int acts_trunc, svcs_trunc, rcvs_trunc, provs_trunc;
    int parsed;
} AxManifest;

static void ax_pool_free(AxPool *p)
{
    if (p->str) {
        for (uint32_t i = 0; i < p->count; ++i)
            free(p->str[i]);
        free(p->str);
    }
    free(p->len);
    memset(p, 0, sizeof *p);
}

static void ax_decode_utf8_str(const uint8_t *p, size_t avail, char **out,
                               size_t *out_len)
{
    size_t pos = 0;
    uint32_t ulen = 0;
    if (pos >= avail) goto fail;
    uint8_t b = p[pos++];
    if (b & 0x80) {
        if (pos >= avail) goto fail;
        ulen = ((uint32_t)(b & 0x7f) << 8) | p[pos++];
    } else {
        ulen = b;
    }
    uint32_t blen = 0;
    if (pos >= avail) goto fail;
    b = p[pos++];
    if (b & 0x80) {
        if (pos >= avail) goto fail;
        blen = ((uint32_t)(b & 0x7f) << 8) | p[pos++];
    } else {
        blen = b;
    }
    if (blen > avail - pos || blen > 4096) goto fail;
    char *s = malloc(blen + 1);
    if (!s) goto fail;
    for (uint32_t i = 0; i < blen; ++i)
        s[i] = p[pos + i] ? (char)p[pos + i] : '?';
    s[blen] = 0;
    *out = s;
    *out_len = blen;
    (void)ulen;
    return;
fail:
    *out = strdup("");
    *out_len = 0;
}

static void ax_decode_utf16_str(const uint8_t *p, size_t avail, char **out,
                                size_t *out_len)
{
    size_t pos = 0;
    uint32_t ulen = 0;
    if (pos + 2 > avail) goto fail;
    uint16_t v = rex_rd16(p + pos);
    pos += 2;
    if (v & 0x8000) {
        if (pos + 2 > avail) goto fail;
        ulen = ((uint32_t)(v & 0x7fff) << 16) | rex_rd16(p + pos);
        pos += 2;
    } else {
        ulen = v;
    }
    if ((uint64_t)ulen * 2 > avail - pos || ulen > 2048)
        goto fail;
    char *s = malloc((size_t)ulen * 3 + 1);
    if (!s) goto fail;
    size_t n = 0;
    for (uint32_t i = 0; i < ulen; ++i) {
        uint16_t c = rex_rd16(p + pos + i * 2);
        if (c < 0x80) {
            s[n++] = (char)c;
        } else if (c < 0x800) {
            s[n++] = (char)(0xc0 | (c >> 6));
            s[n++] = (char)(0x80 | (c & 0x3f));
        } else {
            s[n++] = (char)(0xe0 | (c >> 12));
            s[n++] = (char)(0x80 | ((c >> 6) & 0x3f));
            s[n++] = (char)(0x80 | (c & 0x3f));
        }
    }
    s[n] = 0;
    *out = s;
    *out_len = n;
    return;
fail:
    *out = strdup("");
    *out_len = 0;
}

static int ax_parse_pool(const uint8_t *data, size_t len, size_t off, AxPool *pool)
{
    if (off + 28 > len)
        return 0;
    const uint8_t *ch = data + off;
    uint16_t hdr = rex_rd16(ch + 2);
    uint32_t csize = rex_rd32(ch + 4);
    uint32_t count = rex_rd32(ch + 8);
    uint32_t flags = rex_rd32(ch + 16);
    uint32_t strings_start = rex_rd32(ch + 20);
    if (hdr < 28 || csize > len - off || count > 65536
        || hdr > csize || strings_start > csize
        || (uint64_t)count * 4 > csize - hdr)
        return 0;
    pool->str = calloc(count ? count : 1, sizeof *pool->str);
    pool->len = calloc(count ? count : 1, sizeof *pool->len);
    if (!pool->str || !pool->len) {
        ax_pool_free(pool);
        return 0;
    }
    pool->count = count;
    int utf8 = (flags & 0x100) != 0;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t so = rex_rd32(ch + hdr + i * 4);
        if (so > csize - strings_start) {
            pool->str[i] = strdup("");
            continue;
        }
        const uint8_t *sp = ch + strings_start + so;
        size_t avail = csize - strings_start - so;
        if (utf8)
            ax_decode_utf8_str(sp, avail, &pool->str[i], &pool->len[i]);
        else
            ax_decode_utf16_str(sp, avail, &pool->str[i], &pool->len[i]);
    }
    return 1;
}

static const char *ax_pool_str(const AxPool *p, uint32_t idx, size_t *len)
{
    if (!p->str || idx >= p->count) {
        if (len) *len = 0;
        return "";
    }
    if (len) *len = p->len[idx];
    return p->str[idx] ? p->str[idx] : "";
}

static uint32_t ax_known_res_id(uint32_t rid, const char **name)
{
    switch (rid) {
    case 0x01010003: *name = "name"; return 1;
    case 0x0101021b: *name = "versionCode"; return 1;
    case 0x0101021c: *name = "versionName"; return 1;
    case 0x0101020c: *name = "minSdkVersion"; return 1;
    case 0x01010270: *name = "targetSdkVersion"; return 1;
    case 0x01010572: *name = "compileSdkVersion"; return 1;
    case 0x0101000f: *name = "debuggable"; return 1;
    case 0x01010010: *name = "exported"; return 1;
    case 0x01010006: *name = "permission"; return 1;
    case 0x01010018: *name = "authorities"; return 1;
    case 0x01010280: *name = "allowBackup"; return 1;
    case 0x010104ec: *name = "usesCleartextTraffic"; return 1;
    default: return 0;
    }
}

static void ax_attr_value(const uint8_t *data, size_t len, const AxPool *pool,
                          const uint8_t *attr, char *out, size_t cap)
{
    out[0] = 0;
    uint32_t raw_idx = rex_rd32(attr + 8);
    uint8_t dtype = attr[15];
    uint32_t dval = rex_rd32(attr + 16);
    if (raw_idx != 0xffffffffu && pool->str && raw_idx < pool->count) {
        snprintf(out, cap, "%s", pool->str[raw_idx] ? pool->str[raw_idx] : "");
        return;
    }
    switch (dtype) {
    case 0x03: {
        size_t sl = 0;
        const char *s = ax_pool_str(pool, dval, &sl);
        snprintf(out, cap, "%s", s);
        break;
    }
    case 0x12:
        snprintf(out, cap, "%s", dval ? "true" : "false");
        break;
    case 0x10:
        snprintf(out, cap, "%u", dval);
        break;
    case 0x11:
        snprintf(out, cap, "0x%x", dval);
        break;
    case 0x01:
        snprintf(out, cap, "@0x%08x", dval);
        break;
    default:
        snprintf(out, cap, "0x%x", dval);
        break;
    }
    (void)data; (void)len;
}

static int ax_parse_int(const char *s, uint32_t *out)
{
    if (!s || !*s)
        return 0;
    char *end = NULL;
    unsigned long v = strtoul(s, &end, 0);
    if (end && *end == 0 && end != s) {
        *out = (uint32_t)v;
        return 1;
    }
    if (strcmp(s, "true") == 0) { *out = 1; return 1; }
    if (strcmp(s, "false") == 0) { *out = 0; return 1; }
    return 0;
}

static AxComp *ax_add_comp(AxComp *arr, size_t *n, int *trunc)
{
    if (*n >= 256) {
        *trunc = 1;
        return NULL;
    }
    memset(&arr[*n], 0, sizeof arr[*n]);
    return &arr[(*n)++];
}

static void ax_parse_manifest(const uint8_t *data, size_t len, AxManifest *m)
{
    memset(m, 0, sizeof *m);
    if (len < 8 || rex_rd16(data) != 0x0003)
        return;
    size_t pool_off = 0, resmap_off = 0, resmap_size = 0;
    size_t off = 8;
    uint32_t xml_size = rex_rd32(data + 4);
    size_t end = xml_size <= len && xml_size >= 8 ? xml_size : len;
    while (off + 8 <= end) {
        uint16_t type = rex_rd16(data + off);
        uint32_t csize = rex_rd32(data + off + 4);
        if (csize < 8 || csize > end - off)
            break;
        if (type == 0x0001 && !pool_off)
            pool_off = off;
        if (type == 0x0180) {
            uint16_t hdr = rex_rd16(data + off + 2);
            if (hdr <= csize) {
                resmap_off = off + hdr;
                resmap_size = csize - hdr;
            }
        }
        off += csize;
    }
    if (!pool_off || !ax_parse_pool(data, len, pool_off, &m->pool))
        return;
    m->have_pool = 1;
    uint32_t nres = (uint32_t)(resmap_size / 4);
    off = 8;
    while (off + 8 <= end) {
        uint16_t type = rex_rd16(data + off);
        uint32_t csize = rex_rd32(data + off + 4);
        if (csize < 8 || csize > end - off)
            break;
        if (type == 0x0102) {
            uint16_t hdr = rex_rd16(data + off + 2);
            const uint8_t *ch = data + off;
            if ((size_t)hdr + 20 <= csize) {
                const uint8_t *ae = ch + hdr;
                uint32_t ename_idx = rex_rd32(ae + 4);
                uint16_t astart = rex_rd16(ae + 8);
                uint16_t asize = rex_rd16(ae + 10);
                uint16_t acount = rex_rd16(ae + 12);
                if (asize < 20) asize = 20;
                size_t elen = 0;
                const char *ename = ax_pool_str(&m->pool, ename_idx, &elen);
                int is_manifest = elen == 8 && memcmp(ename, "manifest", 8) == 0;
                int is_uses_sdk = elen == 8 && memcmp(ename, "uses-sdk", 8) == 0;
                int is_app = elen == 11 && memcmp(ename, "application", 11) == 0;
                int is_perm = elen >= 15 && memcmp(ename, "uses-permission", 15) == 0;
                AxComp *cur = NULL;
                if (elen == 7 && memcmp(ename, "service", 7) == 0)
                    cur = ax_add_comp(m->svcs, &m->nsvcs, &m->svcs_trunc);
                else if (elen == 8 && memcmp(ename, "receiver", 8) == 0)
                    cur = ax_add_comp(m->rcvs, &m->nrcvs, &m->rcvs_trunc);
                else if (elen == 8 && memcmp(ename, "provider", 8) == 0)
                    cur = ax_add_comp(m->provs, &m->nprovs, &m->provs_trunc);
                else if (elen == 8 && memcmp(ename, "activity", 8) == 0)
                    cur = ax_add_comp(m->acts, &m->nacts, &m->acts_trunc);
                else if (elen == 14 && memcmp(ename, "activity-alias", 14) == 0)
                    cur = ax_add_comp(m->acts, &m->nacts, &m->acts_trunc);
                size_t apos = (size_t)astart;
                for (uint16_t ai = 0; ai < acount; ++ai) {
                    size_t aoff = (size_t)hdr + apos + (size_t)ai * asize;
                    if (aoff + 20 > csize)
                        break;
                    const uint8_t *at = ch + aoff;
                    uint32_t nidx = rex_rd32(at + 4);
                    size_t nlen = 0;
                    const char *an = ax_pool_str(&m->pool, nidx, &nlen);
                    char known_buf[32];
                    const char *kname = NULL;
                    if ((!an || !*an) && nidx < nres && resmap_off) {
                        uint32_t rid = rex_rd32(data + resmap_off + (size_t)nidx * 4);
                        if (ax_known_res_id(rid, &kname))
                            an = kname;
                    }
                    if (!an || !*an) {
                        if (nidx < nres && resmap_off) {
                            uint32_t rid = rex_rd32(data + resmap_off + (size_t)nidx * 4);
                            if (ax_known_res_id(rid, &kname))
                                an = kname;
                        }
                    }
                    if (!an || !*an) continue;
                    char val[512];
                    ax_attr_value(data, len, &m->pool, at, val, sizeof val);
                    if (is_manifest) {
                        if (strcmp(an, "package") == 0) {
                            uint32_t raw = rex_rd32(at + 8);
                            if (raw != 0xffffffffu && raw < m->pool.count) {
                                m->package = m->pool.str[raw];
                                m->package_len = m->pool.len[raw];
                            }
                        } else if (strcmp(an, "versionCode") == 0) {
                            if (ax_parse_int(val, &m->vc)) m->has_vc = 1;
                        } else if (strcmp(an, "versionName") == 0) {
                            uint32_t raw = rex_rd32(at + 8);
                            if (raw != 0xffffffffu && raw < m->pool.count) {
                                m->vname = m->pool.str[raw];
                                m->vname_len = m->pool.len[raw];
                            }
                        } else if (strcmp(an, "compileSdkVersion") == 0) {
                            if (ax_parse_int(val, &m->compile_sdk)) m->has_compile = 1;
                        }
                    } else if (is_uses_sdk) {
                        if (strcmp(an, "minSdkVersion") == 0) {
                            if (ax_parse_int(val, &m->min_sdk)) m->has_min = 1;
                        } else if (strcmp(an, "targetSdkVersion") == 0) {
                            if (ax_parse_int(val, &m->target_sdk)) m->has_target = 1;
                        }
                    } else if (is_app) {
                        if (strcmp(an, "debuggable") == 0) {
                            uint32_t v = 0;
                            if (ax_parse_int(val, &v)) { m->has_dbg = 1; m->debuggable = v != 0; }
                        } else if (strcmp(an, "allowBackup") == 0) {
                            uint32_t v = 0;
                            if (ax_parse_int(val, &v)) { m->has_backup = 1; m->allow_backup = v != 0; }
                        } else if (strcmp(an, "usesCleartextTraffic") == 0) {
                            uint32_t v = 0;
                            if (ax_parse_int(val, &v)) { m->has_cleartext = 1; m->cleartext = v != 0; }
                        } else if (strcmp(an, "name") == 0) {
                            uint32_t raw = rex_rd32(at + 8);
                            if (raw != 0xffffffffu && raw < m->pool.count) {
                                m->app_name = m->pool.str[raw];
                                m->app_name_len = m->pool.len[raw];
                            }
                        }
                    } else if (is_perm) {
                        if (strcmp(an, "name") == 0) {
                            uint32_t raw = rex_rd32(at + 8);
                            const char *ps = NULL;
                            size_t pl = 0;
                            if (raw != 0xffffffffu && raw < m->pool.count) {
                                ps = m->pool.str[raw];
                                pl = m->pool.len[raw];
                            } else if (val[0]) {
                                ps = NULL;
                            }
                            if (ps && pl) {
                                int dup = 0;
                                for (size_t k = 0; k < m->nperms; ++k)
                                    if (m->perm_lens[k] == pl && memcmp(m->perms[k], ps, pl) == 0) { dup = 1; break; }
                                if (!dup) {
                                    if (m->nperms < 512) {
                                        m->perms[m->nperms] = ps;
                                        m->perm_lens[m->nperms] = pl;
                                        m->nperms++;
                                    } else {
                                        m->perms_trunc = 1;
                                    }
                                }
                            }
                        }
                    } else if (cur) {
                        uint32_t raw = rex_rd32(at + 8);
                        const char *vs = (raw != 0xffffffffu && raw < m->pool.count)
                            ? m->pool.str[raw] : val;
                        size_t vl = (raw != 0xffffffffu && raw < m->pool.count)
                            ? m->pool.len[raw] : strlen(val);
                        if (strcmp(an, "name") == 0) {
                            cur->name = vs;
                            cur->name_len = vl;
                        } else if (strcmp(an, "exported") == 0) {
                            uint32_t v = 0;
                            if (ax_parse_int(val, &v)) {
                                cur->has_exported = 1;
                                cur->exported = v != 0;
                            }
                        } else if (strcmp(an, "permission") == 0) {
                            cur->perm = vs;
                            cur->perm_len = vl;
                        } else if (strcmp(an, "authorities") == 0) {
                            cur->auth = vs;
                            cur->auth_len = vl;
                        }
                    }
                    (void)known_buf;
                }
            }
        }
        off += csize;
    }
    m->parsed = 1;
}


/* ----------------------------------------------------------------- DEX */

typedef struct {
    const uint8_t *d;
    size_t sz;
    char version[8];
    uint32_t checksum;
    uint8_t signature[20];
    uint32_t file_size, header_size, endian_tag;
    uint32_t string_ids_size, string_ids_off;
    uint32_t type_ids_size, type_ids_off;
    uint32_t proto_ids_size, proto_ids_off;
    uint32_t field_ids_size, field_ids_off;
    uint32_t method_ids_size, method_ids_off;
    uint32_t class_defs_size, class_defs_off;
} DexInfo;

static int dex_range_ok(uint64_t off, uint64_t count, uint64_t esz, uint64_t limit)
{
    if (off > limit || count > limit)
        return 0;
    if (esz && count > (limit - off) / esz)
        return 0;
    return 1;
}

static int dex_open(const uint8_t *map, size_t sz, DexInfo *x)
{
    memset(x, 0, sizeof *x);
    if (sz < 112 || memcmp(map, "dex\n", 4) != 0 || map[7] != 0)
        return 0;
    for (int i = 0; i < 3; ++i) {
        if (map[4 + i] < '0' || map[4 + i] > '9')
            return 0;
        x->version[i] = (char)map[4 + i];
    }
    x->d = map;
    x->sz = sz;
    x->checksum = rex_rd32(map + 8);
    memcpy(x->signature, map + 12, 20);
    x->file_size = rex_rd32(map + 32);
    x->header_size = rex_rd32(map + 36);
    x->endian_tag = rex_rd32(map + 40);
    if (x->endian_tag != 0x12345678u || x->header_size < 112
        || x->header_size > sz || x->file_size < x->header_size
        || x->file_size > sz)
        return 0;
    x->string_ids_size = rex_rd32(map + 56);
    x->string_ids_off = rex_rd32(map + 60);
    x->type_ids_size = rex_rd32(map + 64);
    x->type_ids_off = rex_rd32(map + 68);
    x->proto_ids_size = rex_rd32(map + 72);
    x->proto_ids_off = rex_rd32(map + 76);
    x->field_ids_size = rex_rd32(map + 80);
    x->field_ids_off = rex_rd32(map + 84);
    x->method_ids_size = rex_rd32(map + 88);
    x->method_ids_off = rex_rd32(map + 92);
    x->class_defs_size = rex_rd32(map + 96);
    x->class_defs_off = rex_rd32(map + 100);
    if (x->string_ids_size > 4000000 || x->type_ids_size > 2000000
        || x->proto_ids_size > 2000000 || x->field_ids_size > 4000000
        || x->method_ids_size > 4000000 || x->class_defs_size > 2000000)
        return 0;
    if (!dex_range_ok(x->string_ids_off, x->string_ids_size, 4, x->file_size)
        || !dex_range_ok(x->type_ids_off, x->type_ids_size, 4, x->file_size)
        || !dex_range_ok(x->proto_ids_off, x->proto_ids_size, 12, x->file_size)
        || !dex_range_ok(x->field_ids_off, x->field_ids_size, 8, x->file_size)
        || !dex_range_ok(x->method_ids_off, x->method_ids_size, 8, x->file_size)
        || !dex_range_ok(x->class_defs_off, x->class_defs_size, 32, x->file_size))
        return 0;
    return 1;
}

static int dex_get_string(const DexInfo *x, uint32_t idx, Buf *out)
{
    buf_reset(out);
    if (idx >= x->string_ids_size)
        return 0;
    uint32_t off = rex_rd32(x->d + x->string_ids_off + (uint64_t)idx * 4);
    if (off >= x->file_size)
        return 0;
    size_t pos = off;
    uint64_t utf16_len = 0;
    if (!fmt_uleb(x->d, x->file_size, &pos, &utf16_len))
        return 0;
    (void)utf16_len;
    size_t end = pos;
    while (end < x->file_size && x->d[end] && end - pos < 4096)
        end++;
    for (size_t i = pos; i < end; ) {
        uint8_t b = x->d[i];
        if (b < 0x80) {
            buf_ch(out, (char)b);
            i++;
        } else if ((b & 0xe0) == 0xc0 && i + 1 < end) {
            uint32_t cp = ((uint32_t)(b & 0x1f) << 6) | (x->d[i + 1] & 0x3f);
            if (cp == 0) buf_ch(out, '?');
            else if (cp < 0x80) buf_ch(out, (char)cp);
            else {
                buf_ch(out, (char)(0xc0 | (cp >> 6)));
                buf_ch(out, (char)(0x80 | (cp & 0x3f)));
            }
            i += 2;
        } else if ((b & 0xf0) == 0xe0 && i + 2 < end) {
            uint32_t cp = ((uint32_t)(b & 0x0f) << 12)
                        | ((uint32_t)(x->d[i + 1] & 0x3f) << 6)
                        | (x->d[i + 2] & 0x3f);
            if (cp >= 0xd800 && cp <= 0xdfff) buf_ch(out, '?');
            else {
                buf_ch(out, (char)(0xe0 | (cp >> 12)));
                buf_ch(out, (char)(0x80 | ((cp >> 6) & 0x3f)));
                buf_ch(out, (char)(0x80 | (cp & 0x3f)));
            }
            i += 3;
        } else {
            buf_ch(out, '?');
            i++;
        }
    }
    return 1;
}

static int dex_type_desc(const DexInfo *x, uint32_t type_idx, Buf *out)
{
    buf_reset(out);
    if (type_idx >= x->type_ids_size)
        return 0;
    uint32_t desc_idx = rex_rd32(x->d + x->type_ids_off + (uint64_t)type_idx * 4);
    return dex_get_string(x, desc_idx, out);
}

static int dex_proto_sig(const DexInfo *x, uint32_t proto_idx, Buf *out)
{
    buf_reset(out);
    if (proto_idx >= x->proto_ids_size)
        return 0;
    const uint8_t *pe = x->d + x->proto_ids_off + (uint64_t)proto_idx * 12;
    uint32_t ret_type = rex_rd32(pe + 4);
    uint32_t params_off = rex_rd32(pe + 8);
    Buf tb = {0};
    buf_ch(out, '(');
    if (params_off && params_off + 4 <= x->file_size) {
        uint32_t cnt = rex_rd32(x->d + params_off);
        if (cnt > 64) cnt = 64;
        if (params_off + 4 + (uint64_t)cnt * 2 <= x->file_size) {
            for (uint32_t i = 0; i < cnt; ++i) {
                uint16_t ti = rex_rd16(x->d + params_off + 4 + (uint64_t)i * 2);
                if (dex_type_desc(x, ti, &tb) && tb.len)
                    buf_put(out, tb.data, tb.len);
            }
        }
    }
    buf_ch(out, ')');
    if (dex_type_desc(x, ret_type, &tb) && tb.len)
        buf_put(out, tb.data, tb.len);
    free(tb.data);
    return 1;
}

typedef struct {
    Buf name;
    Buf sig;
    uint32_t access;
    uint32_t code_off;
} DexMethod;

typedef struct {
    Buf name;
    Buf type;
    uint32_t access;
} DexField;

static void dex_emit_class(Buf *out, const DexInfo *x, uint32_t ci,
                           uint64_t method_cap, uint64_t field_cap)
{
    const uint8_t *cd = x->d + x->class_defs_off + (uint64_t)ci * 32;
    uint32_t class_idx = rex_rd32(cd);
    uint32_t access = rex_rd32(cd + 4);
    uint32_t super_idx = rex_rd32(cd + 8);
    uint32_t interfaces_off = rex_rd32(cd + 12);
    uint32_t source_idx = rex_rd32(cd + 16);
    uint32_t class_data_off = rex_rd32(cd + 24);
    Buf desc = {0}, sup = {0};
    dex_type_desc(x, class_idx, &desc);
    buf_ch(out, '{');
    int f = 1;
    buf_str_field(out, "descriptor", desc.data ? desc.data : (const uint8_t *)"",
                  desc.len, &f);
    buf_dec_field(out, "class_index", ci, &f);
    buf_hex_field(out, "access_flags", access, &f);
    if (super_idx != 0xffffffffu) {
        dex_type_desc(x, super_idx, &sup);
        buf_str_field(out, "superclass", sup.data ? sup.data : (const uint8_t *)"",
                      sup.len, &f);
    }
    if (interfaces_off && interfaces_off + 4 <= x->file_size) {
        uint32_t cnt = rex_rd32(x->d + interfaces_off);
        if (cnt > 64) cnt = 64;
        buf_key(out, "interfaces", &f);
        buf_ch(out, '[');
        if (interfaces_off + 4 + (uint64_t)cnt * 2 <= x->file_size) {
            Buf ib = {0};
            for (uint32_t i = 0; i < cnt; ++i) {
                uint16_t ti = rex_rd16(x->d + interfaces_off + 4 + (uint64_t)i * 2);
                if (i) buf_ch(out, ',');
                if (dex_type_desc(x, ti, &ib))
                    buf_json_str(out, ib.data ? ib.data : (const uint8_t *)"", ib.len);
                else
                    buf_json_str(out, (const uint8_t *)"", 0);
            }
            free(ib.data);
        }
        buf_ch(out, ']');
    }
    if (source_idx != 0xffffffffu) {
        Buf sb = {0};
        if (dex_get_string(x, source_idx, &sb))
            buf_str_field(out, "source_file", sb.data ? sb.data : (const uint8_t *)"",
                          sb.len, &f);
        free(sb.data);
    }
    uint64_t smethods = 0, imethods = 0, sfields = 0, ifields = 0;
    DexMethod *methods = NULL;
    DexField *fields = NULL;
    size_t nm = 0, nf = 0;
    int methods_trunc = 0, fields_trunc = 0;
    if (class_data_off && class_data_off < x->file_size) {
        size_t pos = class_data_off;
        uint64_t nsf = 0, nif = 0, ndm = 0, nvm = 0;
        int ok = fmt_uleb(x->d, x->file_size, &pos, &nsf)
              && fmt_uleb(x->d, x->file_size, &pos, &nif)
              && fmt_uleb(x->d, x->file_size, &pos, &ndm)
              && fmt_uleb(x->d, x->file_size, &pos, &nvm);
        if (ok && nsf <= 1000000 && nif <= 1000000 && ndm <= 1000000 && nvm <= 1000000) {
            sfields = nsf; ifields = nif;
            smethods = ndm; imethods = nvm;
            uint32_t max_f = (uint64_t)nsf + nif < field_cap ? (uint32_t)(nsf + nif) : (uint32_t)field_cap;
            uint32_t max_m = (uint64_t)ndm + nvm < method_cap ? (uint32_t)(ndm + nvm) : (uint32_t)method_cap;
            if (max_f) fields = calloc(max_f, sizeof *fields);
            if (max_m) methods = calloc(max_m, sizeof *methods);
            uint32_t fidx = 0;
            for (int pass = 0; pass < 2 && ok; ++pass) {
                uint32_t cnt = pass == 0 ? (uint32_t)nsf : (uint32_t)nif;
                fidx = 0;
                for (uint32_t i = 0; i < cnt; ++i) {
                    uint64_t diff = 0, acc = 0;
                    if (!fmt_uleb(x->d, x->file_size, &pos, &diff)
                        || !fmt_uleb(x->d, x->file_size, &pos, &acc)) { ok = 0; break; }
                    if (diff > UINT32_MAX - fidx) { ok = 0; break; }
                    fidx += (uint32_t)diff;
                    if (fidx >= x->field_ids_size) { ok = 0; break; }
                    if (!fields) continue;
                    if (nf < max_f) {
                        const uint8_t *fe = x->d + x->field_ids_off + (uint64_t)fidx * 8;
                        uint16_t ti = rex_rd16(fe + 2);
                        uint32_t ni = rex_rd32(fe + 4);
                        DexField *df = &fields[nf++];
                        dex_get_string(x, ni, &df->name);
                        dex_type_desc(x, ti, &df->type);
                        df->access = (uint32_t)acc;
                    } else {
                        fields_trunc = 1;
                    }
                }
            }
            for (int pass = 0; pass < 2 && ok; ++pass) {
                uint32_t cnt = pass == 0 ? (uint32_t)ndm : (uint32_t)nvm;
                uint32_t midx = 0;
                for (uint32_t i = 0; i < cnt; ++i) {
                    uint64_t diff = 0, acc = 0, code = 0;
                    if (!fmt_uleb(x->d, x->file_size, &pos, &diff)
                        || !fmt_uleb(x->d, x->file_size, &pos, &acc)
                        || !fmt_uleb(x->d, x->file_size, &pos, &code)) { ok = 0; break; }
                    if (diff > UINT32_MAX - midx) { ok = 0; break; }
                    midx += (uint32_t)diff;
                    if (midx >= x->method_ids_size) { ok = 0; break; }
                    if (!methods) continue;
                    if (nm < max_m) {
                        const uint8_t *me = x->d + x->method_ids_off + (uint64_t)midx * 8;
                        uint16_t pi = rex_rd16(me + 2);
                        uint32_t ni = rex_rd32(me + 4);
                        DexMethod *dm = &methods[nm++];
                        dex_get_string(x, ni, &dm->name);
                        dex_proto_sig(x, pi, &dm->sig);
                        dm->access = (uint32_t)acc;
                        dm->code_off = (uint32_t)code;
                    } else {
                        methods_trunc = 1;
                    }
                }
            }
        }
    }
    buf_key(out, "fields_count", &f);
    buf_dec(out, sfields + ifields);
    buf_key(out, "methods_count", &f);
    buf_dec(out, smethods + imethods);
    if (fields) {
        buf_key(out, "fields", &f);
        buf_ch(out, '[');
        for (size_t i = 0; i < nf && i < field_cap; ++i) {
            if (i) buf_ch(out, ',');
            buf_ch(out, '{');
            int xf = 1;
            buf_str_field(out, "name", fields[i].name.data ? fields[i].name.data
                          : (const uint8_t *)"", fields[i].name.len, &xf);
            buf_str_field(out, "type", fields[i].type.data ? fields[i].type.data
                          : (const uint8_t *)"", fields[i].type.len, &xf);
            buf_hex_field(out, "access_flags", fields[i].access, &xf);
            buf_ch(out, '}');
        }
        buf_ch(out, ']');
        buf_bool_field(out, "fields_truncated", fields_trunc, &f);
        for (size_t i = 0; i < nf; ++i) {
            free(fields[i].name.data);
            free(fields[i].type.data);
        }
        free(fields);
    }
    if (methods) {
        buf_key(out, "methods", &f);
        buf_ch(out, '[');
        for (size_t i = 0; i < nm && i < method_cap; ++i) {
            if (i) buf_ch(out, ',');
            buf_ch(out, '{');
            int xf = 1;
            buf_str_field(out, "name", methods[i].name.data ? methods[i].name.data
                          : (const uint8_t *)"", methods[i].name.len, &xf);
            buf_str_field(out, "proto", methods[i].sig.data ? methods[i].sig.data
                          : (const uint8_t *)"", methods[i].sig.len, &xf);
            buf_hex_field(out, "access_flags", methods[i].access, &xf);
            buf_hex_field(out, "code_off", methods[i].code_off, &xf);
            buf_ch(out, '}');
        }
        buf_ch(out, ']');
        buf_bool_field(out, "methods_truncated", methods_trunc, &f);
        for (size_t i = 0; i < nm; ++i) {
            free(methods[i].name.data);
            free(methods[i].sig.data);
        }
        free(methods);
    }
    buf_ch(out, '}');
    free(desc.data);
    free(sup.data);
}

static void dex_emit_header_fields(Buf *out, const DexInfo *x, int *f)
{
    buf_key(out, "format", f);
    buf_json_cstr(out, "DEX", 3);
    buf_key(out, "version", f);
    buf_json_cstr(out, x->version, 3);
    buf_hex_field(out, "checksum", x->checksum, f);
    buf_key(out, "sha1", f);
    fmt_hex_blob(out, x->signature, 20);
    buf_hex_field(out, "file_size", x->file_size, f);
    buf_hex_field(out, "header_size", x->header_size, f);
    buf_dec_field(out, "strings", x->string_ids_size, f);
    buf_dec_field(out, "types", x->type_ids_size, f);
    buf_dec_field(out, "protos", x->proto_ids_size, f);
    buf_dec_field(out, "fields", x->field_ids_size, f);
    buf_dec_field(out, "methods", x->method_ids_size, f);
    buf_dec_field(out, "classes", x->class_defs_size, f);
}

static int emit_dex_query(Buf *out, const uint8_t *path, size_t path_len,
                          uint64_t cursor, uint64_t limit, const uint8_t *filter,
                          size_t filter_len)
{
    if (limit == 0) limit = 64;
    if (limit > 512) limit = 512;
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK)
        return rc;
    DexInfo x;
    if (!dex_open(map, sz, &x)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_hex_field(out, "size", sz, &f);
    dex_emit_header_fields(out, &x, &f);
    buf_key(out, "classes_items", &f);
    buf_ch(out, '[');
    uint64_t emitted = 0, total = 0, more = 0, next_cursor = 0;
    Buf desc = {0};
    uint32_t ci = cursor > x.class_defs_size ? x.class_defs_size : (uint32_t)cursor;
    for (; ci < x.class_defs_size; ++ci) {
        const uint8_t *cd = x.d + x.class_defs_off + (uint64_t)ci * 32;
        uint32_t class_idx = rex_rd32(cd);
        dex_type_desc(&x, class_idx, &desc);
        if (filter_len && desc.len) {
            if (!memmem(desc.data, desc.len, filter, filter_len))
                continue;
        }
        total++;
        if (emitted >= limit) {
            more = 1;
            next_cursor = ci;
            break;
        }
        if (emitted) buf_ch(out, ',');
        dex_emit_class(out, &x, ci, 64, 64);
        emitted++;
    }
    free(desc.data);
    buf_ch(out, ']');
    buf_dec_field(out, "classes_emitted", emitted, &f);
    buf_dec_field(out, "classes_matched", total, &f);
    buf_bool_field(out, "classes_more", more, &f);
    if (more) buf_dec_field(out, "next_cursor", next_cursor, &f);
    buf_key(out, "stop_reason", &f);
    buf_json_cstr(out, more ? "page_limit" : "end", more ? 10 : 3);
    buf_ch(out, '}');
    fmt_close_map(map, sz);
    return AN_OK;
}

/* ---------------------------------------------------------------- APK */

static void apk_emit_comp_array(Buf *out, const char *key, const AxComp *arr,
                                size_t n, int trunc, int *f)
{
    buf_key(out, key, f);
    buf_ch(out, '[');
    for (size_t i = 0; i < n; ++i) {
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int xf = 1;
        buf_str_field(out, "name", (const uint8_t *)(arr[i].name ? arr[i].name : ""),
                      arr[i].name ? arr[i].name_len : 0, &xf);
        if (arr[i].has_exported)
            buf_bool_field(out, "exported", arr[i].exported, &xf);
        if (arr[i].perm)
            buf_str_field(out, "permission", (const uint8_t *)arr[i].perm,
                          arr[i].perm_len, &xf);
        if (arr[i].auth)
            buf_str_field(out, "authorities", (const uint8_t *)arr[i].auth,
                          arr[i].auth_len, &xf);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    char k2[80];
    snprintf(k2, sizeof k2, "%s_truncated", key);
    buf_bool_field(out, k2, trunc, f);
}

static void apk_emit_manifest(Buf *out, const AxManifest *m, int present, int *f)
{
    buf_key(out, "manifest", f);
    buf_ch(out, '{');
    int mf = 1;
    buf_bool_field(out, "present", present, &mf);
    buf_bool_field(out, "parsed", m->parsed, &mf);
    if (m->parsed) {
        if (m->package)
            buf_str_field(out, "package", (const uint8_t *)m->package,
                          m->package_len, &mf);
        if (m->has_vc) buf_dec_field(out, "version_code", m->vc, &mf);
        if (m->vname)
            buf_str_field(out, "version_name", (const uint8_t *)m->vname,
                          m->vname_len, &mf);
        if (m->has_compile) buf_dec_field(out, "compile_sdk", m->compile_sdk, &mf);
        if (m->has_min) buf_dec_field(out, "min_sdk", m->min_sdk, &mf);
        if (m->has_target) buf_dec_field(out, "target_sdk", m->target_sdk, &mf);
        if (m->has_dbg) buf_bool_field(out, "debuggable", m->debuggable, &mf);
        if (m->has_backup) buf_bool_field(out, "allow_backup", m->allow_backup, &mf);
        if (m->has_cleartext)
            buf_bool_field(out, "uses_cleartext_traffic", m->cleartext, &mf);
        if (m->app_name)
            buf_str_field(out, "application", (const uint8_t *)m->app_name,
                          m->app_name_len, &mf);
        buf_key(out, "permissions", &mf);
        buf_ch(out, '[');
        for (size_t i = 0; i < m->nperms; ++i) {
            if (i) buf_ch(out, ',');
            buf_json_cstr(out, m->perms[i], m->perm_lens[i]);
        }
        buf_ch(out, ']');
        buf_bool_field(out, "permissions_truncated", m->perms_trunc, &mf);
        apk_emit_comp_array(out, "activities", m->acts, m->nacts, m->acts_trunc, &mf);
        apk_emit_comp_array(out, "services", m->svcs, m->nsvcs, m->svcs_trunc, &mf);
        apk_emit_comp_array(out, "receivers", m->rcvs, m->nrcvs, m->rcvs_trunc, &mf);
        apk_emit_comp_array(out, "providers", m->provs, m->nprovs, m->provs_trunc, &mf);
    }
    buf_ch(out, '}');
}

typedef struct {
    const uint8_t *name;
    size_t name_len;
    uint64_t usize, csize;
    size_t abi_off, abi_len;
} ApkLib;

static void apk_sig_schemes(const uint8_t *map, size_t sz, const ZipDir *dir,
                            int *v2, int *v3, int *v31)
{
    *v2 = *v3 = *v31 = 0;
    if (dir->cd_off < 32 || dir->cd_off > sz)
        return;
    if (memcmp(map + dir->cd_off - 16, "APK Sig Block 42", 16) != 0)
        return;
    uint64_t block_size = rex_rd64(map + dir->cd_off - 24);
    if (block_size < 24 || block_size > dir->cd_off - 8)
        return;
    uint64_t start = dir->cd_off - block_size - 8;
    if (start + 8 > dir->cd_off - 24)
        return;
    uint64_t end = dir->cd_off - 24;
    uint64_t pos = start + 8;
    int pairs = 0;
    while (pos + 8 <= end && pairs < 64) {
        uint32_t id = rex_rd32(map + pos);
        uint32_t len = rex_rd32(map + pos + 4);
        pos += 8;
        if (len > end - pos)
            break;
        if (id == 0x7109871au) *v2 = 1;
        else if (id == 0xf05368c0u) *v3 = 1;
        else if (id == 0x1b93ad61u) *v31 = 1;
        pos += len;
        pairs++;
    }
}

typedef struct {
    const uint8_t *name;
    size_t name_len;
    uint64_t usize, csize, local_off;
    uint32_t method;
    uint16_t flags;
} ApkDexEnt;

static int emit_apk_query(Buf *out, const uint8_t *path, size_t path_len,
                          uint64_t cursor, uint64_t limit)
{
    if (limit == 0) limit = 64;
    if (limit > AN_MAX_PAGE) return AN_ERR_ARGS;
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK)
        return rc;
    ZipDir dir;
    if (!zip_find_eocd(map, sz, &dir)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    if (cursor > dir.entries || cursor > ZIP_SCAN_LIMIT) {
        fmt_close_map(map, sz);
        return AN_ERR_CURSOR;
    }
    int is_apk = 0, is_jar = 0;
    zip_detect_format(map, sz, &dir, &is_apk, &is_jar);
    int have_manifest = 0;
    ZipEnt manifest_ent;
    memset(&manifest_ent, 0, sizeof manifest_ent);
    ApkDexEnt dexes[16];
    size_t ndex = 0;
    int dex_trunc = 0;
    ApkLib libs[256];
    size_t nlibs = 0;
    int libs_trunc = 0;
    const uint8_t *sig_files[128];
    size_t sig_lens[128];
    size_t nsigs = 0;
    int sigs_trunc = 0;
    uint64_t total_usize = 0, total_csize = 0;
    uint64_t kind_counts[16];
    memset(kind_counts, 0, sizeof kind_counts);
    static const char *const kind_names[16] = {
        "file", "dex", "android_manifest", "resources", "native_lib",
        "signature", "signature_meta", "class", "wasm", "xml", "image",
        "asset", "resource", "directory", "other", "unknown",
    };
    uint64_t pos = dir.cd_off, parsed = 0;
    ZipEnt e;
    while (parsed < dir.entries && parsed < ZIP_SCAN_LIMIT
           && zip_next_entry(map, sz, &dir, &pos, &e)) {
        parsed++;
        if (UINT64_MAX - total_usize < e.usize) total_usize = UINT64_MAX;
        else total_usize += e.usize;
        if (UINT64_MAX - total_csize < e.csize) total_csize = UINT64_MAX;
        else total_csize += e.csize;
        const char *k = zip_kind(e.name, e.name_len);
        int ki = 0;
        for (int q = 15; q >= 0; --q)
            if (strcmp(kind_names[q], k) == 0) { ki = q; break; }
        kind_counts[ki]++;
        if (e.name_len == 19 && memcmp(e.name, "AndroidManifest.xml", 19) == 0 && !have_manifest) {
            have_manifest = 1;
            manifest_ent = e;
        }
        if (e.name_len >= 4 && memcmp(e.name + e.name_len - 4, ".dex", 4) == 0) {
            if (ndex < 16) {
                dexes[ndex].name = e.name;
                dexes[ndex].name_len = e.name_len;
                dexes[ndex].usize = e.usize;
                dexes[ndex].csize = e.csize;
                dexes[ndex].local_off = e.local_off;
                dexes[ndex].method = e.method;
                dexes[ndex].flags = e.flags;
                ndex++;
            } else {
                dex_trunc = 1;
            }
        }
        if (e.name_len >= 4 && memcmp(e.name, "lib/", 4) == 0) {
            size_t a0 = 4, a1 = a0;
            while (a1 < e.name_len && e.name[a1] != '/') a1++;
            if (a1 < e.name_len) {
                if (nlibs < 256) {
                    libs[nlibs].name = e.name;
                    libs[nlibs].name_len = e.name_len;
                    libs[nlibs].usize = e.usize;
                    libs[nlibs].csize = e.csize;
                    libs[nlibs].abi_off = a0;
                    libs[nlibs].abi_len = a1 - a0;
                    nlibs++;
                } else {
                    libs_trunc = 1;
                }
            }
        }
        if (e.name_len >= 9 && memcmp(e.name, "META-INF/", 9) == 0) {
            int issig = 0;
            if (e.name_len >= 4 && memcmp(e.name + e.name_len - 4, ".RSA", 4) == 0) issig = 1;
            if (e.name_len >= 4 && memcmp(e.name + e.name_len - 4, ".DSA", 4) == 0) issig = 1;
            if (e.name_len >= 3 && memcmp(e.name + e.name_len - 3, ".EC", 3) == 0) issig = 1;
            if (e.name_len >= 3 && memcmp(e.name + e.name_len - 3, ".SF", 3) == 0) issig = 1;
            if (e.name_len >= 11 && memcmp(e.name + e.name_len - 11, "MANIFEST.MF", 11) == 0) issig = 1;
            if (issig) {
                if (nsigs < 128) {
                    sig_files[nsigs] = e.name;
                    sig_lens[nsigs] = e.name_len;
                    nsigs++;
                } else {
                    sigs_trunc = 1;
                }
            }
        }
    }

    AxManifest man;
    memset(&man, 0, sizeof man);
    if (have_manifest) {
        uint8_t *mdata = NULL;
        size_t mlen = 0;
        int owned = 0;
        if (zip_extract(map, sz, &manifest_ent, 8u << 20, &mdata, &mlen, &owned)) {
            ax_parse_manifest(mdata, mlen, &man);
            if (owned) free(mdata);
        }
    }

    int v2 = 0, v3 = 0, v31 = 0;
    apk_sig_schemes(map, sz, &dir, &v2, &v3, &v31);

    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_hex_field(out, "size", sz, &f);
    buf_key(out, "format", &f);
    const char *fmt = is_apk ? "APK" : is_jar ? "JAR" : "ZIP";
    buf_json_cstr(out, fmt, 3);
    buf_dec_field(out, "entries_total", dir.entries, &f);
    buf_dec_field(out, "entries_parsed", parsed, &f);
    buf_bool_field(out, "summary_partial", parsed < dir.entries, &f);
    buf_hex_field(out, "total_uncompressed_size", total_usize, &f);
    buf_hex_field(out, "total_compressed_size", total_csize, &f);
    buf_key(out, "entry_kinds", &f);
    buf_ch(out, '{');
    int kf = 1;
    for (int i = 0; i < 16; ++i) {
        if (!kind_counts[i]) continue;
        buf_dec_field(out, kind_names[i], kind_counts[i], &kf);
    }
    buf_ch(out, '}');
    apk_emit_manifest(out, &man, have_manifest, &f);

    /* Parse DEX headers (bounded inflate per DEX) into a temporary array. */
    Buf dex_json = {0};
    buf_lit(&dex_json, "[");
    int dex_first = 1;
    uint64_t dex_classes = 0, dex_methods = 0, dex_fields = 0, dex_strings = 0;
    for (size_t i = 0; i < ndex; ++i) {
        ApkDexEnt *de = &dexes[i];
        ZipEnt ze = {
            .name = de->name, .name_len = de->name_len, .method = (uint16_t)de->method,
            .flags = de->flags, .csize = de->csize, .usize = de->usize,
            .local_off = de->local_off,
        };
        uint8_t *data = NULL;
        size_t dlen = 0;
        int owned = 0;
        DexInfo dx;
        int ok = zip_extract(map, sz, &ze, 64u << 20, &data, &dlen, &owned)
              && dex_open(data, dlen, &dx);
        if (!dex_first) buf_ch(&dex_json, ',');
        dex_first = 0;
        buf_ch(&dex_json, '{');
        int xf = 1;
        buf_str_field(&dex_json, "name", de->name, de->name_len, &xf);
        buf_hex_field(&dex_json, "uncompressed_size", de->usize, &xf);
        buf_hex_field(&dex_json, "compressed_size", de->csize, &xf);
        if (ok) {
            buf_key(&dex_json, "version", &xf);
            buf_json_cstr(&dex_json, dx.version, 3);
            buf_dec_field(&dex_json, "strings", dx.string_ids_size, &xf);
            buf_dec_field(&dex_json, "types", dx.type_ids_size, &xf);
            buf_dec_field(&dex_json, "protos", dx.proto_ids_size, &xf);
            buf_dec_field(&dex_json, "fields", dx.field_ids_size, &xf);
            buf_dec_field(&dex_json, "methods", dx.method_ids_size, &xf);
            buf_dec_field(&dex_json, "classes", dx.class_defs_size, &xf);
            dex_classes += dx.class_defs_size;
            dex_methods += dx.method_ids_size;
            dex_fields += dx.field_ids_size;
            dex_strings += dx.string_ids_size;
        } else {
            buf_bool_field(&dex_json, "error", 1, &xf);
        }
        buf_ch(&dex_json, '}');
        if (owned && data) free(data);
    }
    buf_ch(&dex_json, ']');
    buf_key(out, "dex_items", &f);
    buf_put(out, dex_json.data, dex_json.len);
    free(dex_json.data);
    buf_dec_field(out, "dex_classes", dex_classes, &f);
    buf_dec_field(out, "dex_methods", dex_methods, &f);
    buf_dec_field(out, "dex_fields", dex_fields, &f);
    buf_dec_field(out, "dex_strings", dex_strings, &f);
    buf_bool_field(out, "dex_truncated", dex_trunc, &f);

    buf_key(out, "native_libs", &f);
    buf_ch(out, '[');
    for (size_t i = 0; i < nlibs; ++i) {
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int xf = 1;
        buf_str_field(out, "path", libs[i].name, libs[i].name_len, &xf);
        buf_str_field(out, "abi", libs[i].name + libs[i].abi_off,
                      libs[i].abi_len, &xf);
        buf_hex_field(out, "uncompressed_size", libs[i].usize, &xf);
        buf_hex_field(out, "compressed_size", libs[i].csize, &xf);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_bool_field(out, "native_libs_truncated", libs_trunc, &f);
    buf_key(out, "abis", &f);
    buf_ch(out, '[');
    int abi_first = 1;
    for (size_t i = 0; i < nlibs; ++i) {
        int dup = 0;
        for (size_t j = 0; j < i; ++j) {
            if (libs[j].abi_len == libs[i].abi_len
                && memcmp(libs[j].name + libs[j].abi_off,
                          libs[i].name + libs[i].abi_off, libs[i].abi_len) == 0) {
                dup = 1;
                break;
            }
        }
        if (dup) continue;
        if (!abi_first) buf_ch(out, ',');
        abi_first = 0;
        buf_json_str(out, libs[i].name + libs[i].abi_off, libs[i].abi_len);
    }
    buf_ch(out, ']');

    buf_key(out, "signature_files", &f);
    buf_ch(out, '[');
    for (size_t i = 0; i < nsigs; ++i) {
        if (i) buf_ch(out, ',');
        buf_json_str(out, sig_files[i], sig_lens[i]);
    }
    buf_ch(out, ']');
    buf_bool_field(out, "signature_files_truncated", sigs_trunc, &f);
    buf_key(out, "signing_schemes", &f);
    buf_ch(out, '{');
    int sf = 1;
    buf_bool_field(out, "v1", nsigs > 0, &sf);
    buf_bool_field(out, "v2", v2, &sf);
    buf_bool_field(out, "v3", v3, &sf);
    buf_bool_field(out, "v31", v31, &sf);
    buf_ch(out, '}');

    zip_emit_page(out, map, sz, &dir, cursor, limit, &f);
    buf_ch(out, '}');
    ax_pool_free(&man.pool);
    fmt_close_map(map, sz);
    return AN_OK;
}

/* --------------------------------------------------------- Detection */

static const char *fmt_elf_machine_name(uint16_t m)
{
    switch (m) {
    case 3: return "x86";
    case 8: return "mips";
    case 20: return "powerpc";
    case 21: return "powerpc64";
    case 40: return "arm";
    case 62: return "x86-64";
    case 183: return "aarch64";
    case 243: return "riscv";
    case 247: return "bpf";
    case 258: return "loongarch";
    default: return "unknown";
    }
}

static int clr_pe_runtime_present(const uint8_t *map, size_t sz);

static int emit_detect_query(Buf *out, const uint8_t *path, size_t path_len)
{
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK)
        return rc;
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_hex_field(out, "size", sz, &f);
    int matched = 0;
    if (sz >= 16 && map[0] == 0x7f && map[1] == 'E' && map[2] == 'L' && map[3] == 'F') {
        matched = 1;
        RexElfHdr eh;
        int hp = rex_parse_elf_header(map, sz, &eh);
        uint8_t cls = map[4], data = map[5];
        uint16_t etype_img = sz >= 18 && data == 1 ? rex_rd16(map + 16) : 0;
        uint16_t mach = sz >= 20 && data == 1 ? rex_rd16(map + 18) : 0;
        uint64_t entry = hp == 0 ? eh.entry : 0;
        buf_key(out, "format", &f);
        buf_json_cstr(out, cls == 2 ? "ELF64" : "ELF32", 5);
        buf_key(out, "kind", &f);
        buf_json_cstr(out, "elf", 3);
        buf_key(out, "arch", &f);
        const char *an = hp == 0 ? rex_arch_name(eh.arch) : fmt_elf_machine_name(mach);
        buf_json_cstr(out, an, strlen(an));
        buf_dec_field(out, "bits", cls == 2 ? 64 : 32, &f);
        buf_key(out, "endian", &f);
        buf_json_cstr(out, data == 1 ? "little" : "big", data == 1 ? 6 : 3);
        buf_key(out, "elf_type", &f);
        const char *tn = etype_img == 1 ? "rel" : etype_img == 2 ? "exec"
                       : etype_img == 3 ? "shared" : etype_img == 4 ? "core" : "other";
        buf_json_cstr(out, tn, strlen(tn));
        buf_hex_field(out, "entry", entry, &f);
        buf_bool_field(out, "engine_supported", hp == 0, &f);
        if (hp == 0) {
            buf_dec_field(out, "phnum", eh.phnum, &f);
            buf_dec_field(out, "shnum", eh.shnum, &f);
            if (eh.arch == REX_ARCH_ARM)
                buf_bool_field(out, "thumb", (eh.entry & 1) != 0, &f);
        }
    } else if (sz >= 64 && map[0] == 'M' && map[1] == 'Z') {
        PeMeta pm;
        if (pe_parse_meta(map, sz, &pm)) {
            matched = 1;
            buf_key(out, "kind", &f);
            buf_json_cstr(out, "pe", 2);
            buf_key(out, "arch", &f);
            const char *an = pe_machine_name(pm.machine);
            buf_json_cstr(out, an, strlen(an));
            buf_dec_field(out, "bits", pm.plus ? 64 : 32, &f);
            buf_key(out, "endian", &f);
            buf_json_cstr(out, "little", 6);
            buf_bool_field(out, "engine_supported",
                           ((pm.plus && pm.machine == 0x8664)
                            || (!pm.plus && pm.machine == 0x14c))
                           && pe_code_layout(map, sz, pm.secoff, pm.nsecs, pm.image_base), &f);
            pe_emit_summary_fields(out, &pm, &f);
            if (clr_pe_runtime_present(map, sz))
                buf_bool_field(out, "clr_runtime", 1, &f);
        }
    } else if (sz >= 24 && map[0] == 0xca && map[1] == 0xfe && map[2] == 0xba
               && map[3] == 0xbe && fmt_rd16be(map + 6) >= 45 && fmt_rd16be(map + 6) <= 100) {
        matched = 1;
        buf_key(out, "format", &f);
        buf_json_cstr(out, "JavaClass", 9);
        buf_key(out, "kind", &f);
        buf_json_cstr(out, "java_class", 10);
        buf_dec_field(out, "major_version", fmt_rd16be(map + 6), &f);
        buf_dec_field(out, "minor_version", fmt_rd16be(map + 4), &f);
        buf_dec_field(out, "constant_pool_count", fmt_rd16be(map + 8), &f);
        buf_bool_field(out, "engine_supported", 0, &f);
    } else if (sz >= 8 && (macho_is_fat(map, sz)
                || (map[0] == 0xcf && map[1] == 0xfa && map[2] == 0xed && map[3] == 0xfe)
                || (map[0] == 0xce && map[1] == 0xfa && map[2] == 0xed && map[3] == 0xfe)
                 || (map[0] == 0xfe && map[1] == 0xed && map[2] == 0xfa
                     && (map[3] == 0xce || map[3] == 0xcf)))) {
        matched = 1;
        buf_key(out, "format", &f);
        if (macho_is_fat(map, sz)) {
            int be = map[0] == 0xca && map[1] == 0xfe;
            uint32_t nfat = be ? fmt_rd32be(map + 4) : rex_rd32(map + 4);
            buf_json_cstr(out, "Mach-O Fat", 10);
            buf_key(out, "kind", &f);
            buf_json_cstr(out, "macho", 5);
            buf_dec_field(out, "slices", nfat, &f);
            if (nfat && 8 + 20 <= sz) {
                uint32_t cpu = be ? fmt_rd32be(map + 8) : rex_rd32(map + 8);
                buf_key(out, "arch", &f);
                const char *an = macho_cpu_name(cpu);
                buf_json_cstr(out, an, strlen(an));
            }
            buf_bool_field(out, "engine_supported", 0, &f);
        } else {
            MachHdr mh;
            if (mach_parse_hdr(map, sz, &mh)) {
                buf_json_cstr(out, "Mach-O", 6);
                buf_key(out, "kind", &f);
                buf_json_cstr(out, "macho", 5);
                buf_key(out, "arch", &f);
                const char *an = macho_cpu_name(mh.cputype);
                buf_json_cstr(out, an, strlen(an));
                buf_dec_field(out, "bits", mh.is64 ? 64 : 32, &f);
                buf_key(out, "endian", &f);
                buf_json_cstr(out, mh.be ? "big" : "little", mh.be ? 3 : 6);
                buf_key(out, "filetype", &f);
                const char *ft = macho_filetype_name(mh.filetype);
                buf_json_cstr(out, ft, strlen(ft));
                buf_dec_field(out, "ncmds", mh.ncmds, &f);
                buf_bool_field(out, "engine_supported", macho_code_layout(map, sz) != 0, &f);
            } else {
                matched = 0;
                buf_reset(out);
                buf_ch(out, '{');
                int f2 = 1;
                buf_dec_field(out, "schema_version", 1, &f2);
                buf_hex_field(out, "size", sz, &f2);
                buf_key(out, "format", &f2);
                buf_json_cstr(out, "unknown", 7);
                buf_key(out, "kind", &f2);
                buf_json_cstr(out, "raw", 3);
                buf_bool_field(out, "engine_supported", 0, &f2);
                f = f2;
            }
        }
    } else if (sz >= 20 && map[0] != 'M' && map[0] != 0x7f
               && (rex_rd16(map) == 0x14c || rex_rd16(map) == 0x8664
                   || rex_rd16(map) == 0x1c0 || rex_rd16(map) == 0x1c4
                   || rex_rd16(map) == 0xaa64)) {
        CoffInfo ci;
        if (coff_open(map, sz, &ci)) {
            matched = 1;
            buf_key(out, "format", &f);
            buf_json_cstr(out, "COFF", 4);
            buf_key(out, "kind", &f);
            buf_json_cstr(out, "coff", 4);
            buf_key(out, "arch", &f);
            const char *an = coff_machine_name(ci.machine);
            buf_json_cstr(out, an, strlen(an));
            buf_dec_field(out, "bits", ci.machine == 0x8664 || ci.machine == 0xaa64 ? 64 : 32, &f);
            buf_hex_field(out, "timestamp", ci.timestamp, &f);
            buf_dec_field(out, "sections", ci.nsecs, &f);
            int exec = 0;
            for (uint16_t si = 0; si < ci.nsecs; ++si) {
                uint32_t ch = rex_rd32(map + ci.secoff + (uint64_t)si * 40 + 36);
                if (ch & 0x20000000u) exec = 1;
            }
            buf_bool_field(out, "engine_supported",
                           (ci.machine == 0x14c || ci.machine == 0x8664)
                           && ci.optsz == 0 && exec, &f);
        }
    } else if (sz >= 22 && map[0] == 'P' && map[1] == 'K') {
        ZipDir zd;
        if (zip_find_eocd(map, sz, &zd)) {
            matched = 1;
            int is_apk = 0, is_jar = 0;
            zip_detect_format(map, sz, &zd, &is_apk, &is_jar);
            buf_key(out, "format", &f);
            buf_json_cstr(out, is_apk ? "APK" : is_jar ? "JAR" : "ZIP", 3);
            buf_key(out, "kind", &f);
            buf_json_cstr(out, is_apk ? "apk" : is_jar ? "jar" : "zip",
                          is_apk ? 3 : is_jar ? 3 : 3);
            buf_dec_field(out, "entries", zd.entries, &f);
            buf_bool_field(out, "zip64", zd.zip64, &f);
            buf_bool_field(out, "engine_supported", 0, &f);
        }
    } else if (sz >= 112 && memcmp(map, "dex\n", 4) == 0 && map[7] == 0) {
        DexInfo dx;
        if (dex_open(map, sz, &dx)) {
            matched = 1;
            dex_emit_header_fields(out, &dx, &f);
            buf_key(out, "kind", &f);
            buf_json_cstr(out, "dex", 3);
            buf_bool_field(out, "engine_supported", 0, &f);
        }
    } else if (sz >= 8 && rex_rd32(map) == 0x6d736100u) {
        matched = 1;
        buf_key(out, "format", &f);
        buf_json_cstr(out, "WebAssembly", 11);
        buf_key(out, "kind", &f);
        buf_json_cstr(out, "wasm", 4);
        buf_dec_field(out, "version", rex_rd32(map + 4), &f);
        buf_bool_field(out, "engine_supported", 0, &f);
    } else if (sz >= 56 && memcmp(map, "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS", 29) == 0) {
        matched = 1;
        buf_key(out, "format", &f);
        buf_json_cstr(out, "PDB", 3);
        buf_key(out, "kind", &f);
        buf_json_cstr(out, "pdb", 3);
        buf_dec_field(out, "msf_version", 7, &f);
        buf_dec_field(out, "block_size", rex_rd32(map + 32), &f);
        buf_dec_field(out, "num_blocks", rex_rd32(map + 40), &f);
        buf_hex_field(out, "num_directory_bytes", rex_rd32(map + 44), &f);
        buf_bool_field(out, "engine_supported", 1, &f);
    } else if (sz >= 8 && memcmp(map, "!<arch>\n", 8) == 0) {
        matched = 1;
        buf_key(out, "format", &f);
        buf_json_cstr(out, "ar", 2);
        buf_key(out, "kind", &f);
        buf_json_cstr(out, "archive", 7);
        buf_bool_field(out, "engine_supported", 1, &f);
    }
    if (!matched) {
        buf_key(out, "format", &f);
        buf_json_cstr(out, "unknown", 7);
        buf_key(out, "kind", &f);
        buf_json_cstr(out, "raw", 3);
        buf_bool_field(out, "engine_supported", 0, &f);
    }
    buf_key(out, "magic_hex", &f);
    size_t show = sz < 16 ? sz : 16;
    fmt_hex_blob(out, map, show);
    buf_ch(out, '}');
    fmt_close_map(map, sz);
    return AN_OK;
}
