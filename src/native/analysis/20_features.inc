#include <dirent.h>
#include <time.h>
/* P3/P4/P5 feature readers: BTF/CTF, Go pclntab, core dumps, foreign formats. */

static int feature_section_blob(const char *name, const uint8_t **data, size_t *size)
{
    const RexSec *s = find_section_name(name);
    if (!s || s->off > G.size || s->size > G.size - s->off || s->size > (64ull << 20))
        return 0;
    *data = G.map + s->off;
    *size = (size_t)s->size;
    return 1;
}

static const char *btf_kind_name(uint32_t k)
{
    static const char *names[] = {
        "UNKN","INT","PTR","ARRAY","STRUCT","UNION","ENUM","FWD","TYPEDEF",
        "VOLATILE","CONST","RESTRICT","FUNC","FUNC_PROTO","VAR","DATASEC",
        "FLOAT","DECL_TAG","TYPE_TAG","ENUM64"
    };
    return k < sizeof names / sizeof names[0] ? names[k] : "UNKNOWN";
}

static int btf_extra_size(uint32_t kind, uint32_t vlen)
{
    switch (kind) {
    case 1: return 4;
    case 3: return 12;
    case 4: case 5: return vlen > 100000 ? -1 : (int)(vlen * 12);
    case 6: return vlen > 100000 ? -1 : (int)(vlen * 8);
    case 13: return vlen > 100000 ? -1 : (int)(vlen * 8);
    case 14: return 4;
    case 15: return vlen > 100000 ? -1 : (int)(vlen * 12);
    case 17: return 4;
    case 19: return vlen > 100000 ? -1 : (int)(vlen * 12);
    default: return 0;
    }
}

static int emit_btf_query(Buf *out, uint64_t cursor, uint64_t limit,
                          const uint8_t *filter, size_t flen)
{
    if (limit == 0 || limit > 512) limit = 64;
    const uint8_t *sec = NULL;
    size_t sz = 0;
    if (!feature_section_blob(".BTF", &sec, &sz) || sz < 24)
        return AN_ERR_NOT_FOUND;
    if (rex_rd16(sec) != 0xeb9f)
        return AN_ERR_NOT_ELF;
    uint32_t hdr_len = rex_rd32(sec + 4);
    uint32_t type_off = rex_rd32(sec + 8), type_len = rex_rd32(sec + 12);
    uint32_t str_off = rex_rd32(sec + 16), str_len = rex_rd32(sec + 20);
    if (hdr_len < 24 || hdr_len > sz || type_off > sz - hdr_len
        || type_len > sz - hdr_len - type_off || str_off > sz - hdr_len
        || str_len > sz - hdr_len - str_off)
        return AN_ERR_ARGS;
    const uint8_t *types = sec + hdr_len + type_off;
    const uint8_t *types_end = types + type_len;
    const uint8_t *strs = sec + hdr_len + str_off;
    size_t strsz = str_len;
    const uint8_t *p = types;
    uint64_t idx = 0, emitted = 0, matched = 0;
    int more = 0;
    buf_lit(out, "{\"schema_version\":1,\"source\":\"BTF\",\"items\":[");
    while (p + 12 <= types_end) {
        if (idx >= 200000) break;
        uint32_t name_off = rex_rd32(p);
        uint32_t info = rex_rd32(p + 4);
        uint32_t sz_or_type = rex_rd32(p + 8);
        uint32_t kind = (info >> 24) & 0x1f;
        uint32_t vlen = info & 0xffff;
        int extra = btf_extra_size(kind, vlen);
        if (extra < 0 || (size_t)(types_end - (p + 12)) < (size_t)extra)
            break;
        const uint8_t *nm = strs;
        size_t nl = 0;
        if (name_off < strsz) {
            const uint8_t *q = strs + name_off;
            size_t rest = strsz - name_off;
            const uint8_t *nul = memchr(q, 0, rest);
            nl = nul ? (size_t)(nul - q) : rest;
            nm = q;
        }
        int match = flen == 0
            || (nl >= flen && memmem(nm, nl, filter, flen) != NULL);
        if (match) {
            if (cursor > 0) {
                cursor--;
            } else if (emitted < limit) {
                if (emitted) buf_ch(out, ',');
                buf_ch(out, '{');
                int f = 1;
                buf_dec_field(out, "id", idx + 1, &f);
                buf_key(out, "kind", &f);
                const char *kn = btf_kind_name(kind);
                buf_json_cstr(out, kn, strlen(kn));
                buf_str_field(out, "name", nm, nl, &f);
                buf_hex_field(out, "size_or_type", sz_or_type, &f);
                if (vlen) buf_dec_field(out, "vlen", vlen, &f);
                if (kind == 4 || kind == 5) {
                    buf_key(out, "members", &f);
                    buf_ch(out, '[');
                    const uint8_t *mp = p + 12;
                    for (uint32_t mi = 0; mi < vlen && mi < 256; ++mi, mp += 12) {
                        if (mi) buf_ch(out, ',');
                        uint32_t mo = rex_rd32(mp);
                        const uint8_t *mn = strs;
                        size_t mnl = 0;
                        if (mo < strsz) {
                            const uint8_t *q = strs + mo;
                            const uint8_t *nul = memchr(q, 0, strsz - mo);
                            mnl = nul ? (size_t)(nul - q) : strsz - mo;
                            mn = q;
                        }
                        buf_ch(out, '{');
                        int mf = 1;
                        buf_str_field(out, "name", mn, mnl, &mf);
                        buf_dec_field(out, "type", rex_rd32(mp + 4), &mf);
                        uint32_t bo = rex_rd32(mp + 8);
                        if (info & 0x80000000u) {
                            buf_dec_field(out, "bit_size", bo >> 24, &mf);
                            buf_dec_field(out, "bit_offset", bo & 0xffffffu, &mf);
                        } else {
                            buf_dec_field(out, "offset_bits", bo, &mf);
                        }
                        buf_ch(out, '}');
                    }
                    buf_ch(out, ']');
                } else if (kind == 6 || kind == 19) {
                    buf_key(out, "enumerators", &f);
                    buf_ch(out, '[');
                    const uint8_t *ep = p + 12;
                    for (uint32_t ei = 0; ei < vlen && ei < 256; ++ei) {
                        if (ei) buf_ch(out, ',');
                        uint32_t eo = rex_rd32(ep);
                        const uint8_t *en = strs;
                        size_t enl = 0;
                        if (eo < strsz) {
                            const uint8_t *q = strs + eo;
                            const uint8_t *nul = memchr(q, 0, strsz - eo);
                            enl = nul ? (size_t)(nul - q) : strsz - eo;
                            en = q;
                        }
                        buf_ch(out, '{');
                        int ef = 1;
                        buf_str_field(out, "name", en, enl, &ef);
                        if (kind == 6) {
                            buf_i64_field(out, "value", (int32_t)rex_rd32(ep + 4), &ef);
                            ep += 8;
                        } else {
                            buf_i64_field(out, "value", (int64_t)rex_rd64(ep + 4), &ef);
                            ep += 12;
                        }
                        buf_ch(out, '}');
                    }
                    buf_ch(out, ']');
                } else if (kind == 13) {
                    buf_key(out, "params", &f);
                    buf_ch(out, '[');
                    const uint8_t *pp = p + 12;
                    for (uint32_t pi = 0; pi < vlen && pi < 256; ++pi, pp += 8) {
                        if (pi) buf_ch(out, ',');
                        uint32_t po = rex_rd32(pp);
                        const uint8_t *pn = strs;
                        size_t pnl = 0;
                        if (po < strsz) {
                            const uint8_t *q = strs + po;
                            const uint8_t *nul = memchr(q, 0, strsz - po);
                            pnl = nul ? (size_t)(nul - q) : strsz - po;
                            pn = q;
                        }
                        buf_ch(out, '{');
                        int pf = 1;
                        buf_str_field(out, "name", pn, pnl, &pf);
                        buf_dec_field(out, "type", rex_rd32(pp + 4), &pf);
                        buf_ch(out, '}');
                    }
                    buf_ch(out, ']');
                }
                buf_ch(out, '}');
                emitted++;
            } else {
                more = 1;
            }
            matched++;
        }
        p += 12 + extra;
        idx++;
    }
    buf_lit(out, "],\"count\":");
    buf_dec(out, matched);
    buf_lit(out, ",\"stop_reason\":");
    buf_json_cstr(out, more ? "page_limit" : "end", more ? 10 : 3);
    if (more) {
        buf_lit(out, ",\"next_cursor\":");
        buf_hex_str(out, (uint64_t)emitted);
    }
    buf_ch(out, '}');
    return AN_OK;
}

static uint32_t feature_rd32(const uint8_t *p, int be)
{
    if (!be) return rex_rd32(p);
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] << 8) | p[3];
}

static int emit_ctf_query(Buf *out)
{
    const uint8_t *sec = NULL;
    size_t sz = 0;
    if (!feature_section_blob(".ctf", &sec, &sz) && !feature_section_blob(".SUNW_ctf", &sec, &sz))
        return AN_ERR_NOT_FOUND;
    if (sz < 40)
        return AN_ERR_ARGS;
    int be = 0;
    uint16_t magic = rex_rd16(sec);
    if (magic != 0xdff2) {
        uint16_t mbe = (uint16_t)((sec[0] << 8) | sec[1]);
        if (mbe == 0xdff2) { be = 1; magic = mbe; }
        else if (magic == 0xdffa || mbe == 0xdffa) { magic = 0xdffa; be = (mbe == 0xdffa); }
        else return AN_ERR_NOT_ELF;
    }
    uint8_t version = sec[2], flags = sec[3];
    uint64_t off_lbl = 0, off_obj = 0, off_func = 0, off_var = 0;
    uint64_t off_type = 0, off_str = 0, str_len = 0;
    if (magic == 0xdff2 && version >= 4 && sz >= 52) {
        off_lbl = feature_rd32(sec + 16, be);
        off_obj = feature_rd32(sec + 20, be);
        off_func = feature_rd32(sec + 24, be);
        off_var = feature_rd32(sec + 36, be);
        off_type = feature_rd32(sec + 40, be);
        off_str = feature_rd32(sec + 44, be);
        str_len = feature_rd32(sec + 48, be);
    } else if (magic == 0xdff2 && version >= 2) {
        off_lbl = feature_rd32(sec + 12, be);
        off_obj = feature_rd32(sec + 16, be);
        off_func = feature_rd32(sec + 20, be);
        off_var = feature_rd32(sec + 24, be);
        off_type = feature_rd32(sec + 28, be);
        off_str = feature_rd32(sec + 32, be);
        str_len = feature_rd32(sec + 36, be);
    } else if (magic == 0xdff2 && version == 1 && sz >= 28) {
        off_lbl = feature_rd32(sec + 12, be);
        off_obj = feature_rd32(sec + 16, be);
        off_func = feature_rd32(sec + 20, be);
        off_type = feature_rd32(sec + 24, be);
        off_str = feature_rd32(sec + 28, be);
        if (sz >= 32) str_len = feature_rd32(sec + 32, be);
    } else if (magic == 0xdffa && sz >= 24) {
        off_lbl = be ? (uint16_t)((sec[4] << 8) | sec[5]) : rex_rd16(sec + 4);
        off_obj = be ? (uint16_t)((sec[6] << 8) | sec[7]) : rex_rd16(sec + 6);
        off_func = be ? (uint16_t)((sec[8] << 8) | sec[9]) : rex_rd16(sec + 8);
        off_var = be ? (uint16_t)((sec[10] << 8) | sec[11]) : rex_rd16(sec + 10);
        off_type = be ? (uint16_t)((sec[12] << 8) | sec[13]) : rex_rd16(sec + 12);
        off_str = be ? (uint16_t)((sec[14] << 8) | sec[15]) : rex_rd16(sec + 14);
        str_len = be ? (uint16_t)((sec[16] << 8) | sec[17]) : rex_rd16(sec + 16);
    } else {
        return AN_ERR_UNSUPPORTED;
    }
    if (off_str > sz) return AN_ERR_ARGS;
    if (str_len == 0 || str_len > sz - off_str) str_len = sz - off_str;
    const uint8_t *strs = sec + off_str;
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "source", &f);
    buf_json_cstr(out, "CTF", 3);
    buf_hex_field(out, "magic", magic, &f);
    buf_dec_field(out, "version", version, &f);
    buf_hex_field(out, "flags", flags, &f);
    buf_bool_field(out, "big_endian", be, &f);
    buf_hex_field(out, "label_offset", off_lbl, &f);
    buf_hex_field(out, "object_offset", off_obj, &f);
    buf_hex_field(out, "func_offset", off_func, &f);
    buf_hex_field(out, "var_offset", off_var, &f);
    buf_hex_field(out, "type_offset", off_type, &f);
    buf_hex_field(out, "string_offset", off_str, &f);
    buf_key(out, "strings", &f);
    buf_ch(out, '[');
    size_t pos = 0;
    if (pos < str_len && strs[pos] == 0) pos++;
    uint64_t ns = 0;
    while (pos < str_len && ns < 256) {
        size_t start = pos;
        while (pos < str_len && strs[pos]) pos++;
        if (ns) buf_ch(out, ',');
        buf_json_str(out, strs + start, pos - start);
        ns++;
        if (pos < str_len) pos++;
    }
    buf_ch(out, ']');
    buf_dec_field(out, "string_count", ns, &f);
    buf_dec_field(out, "type_bytes", off_type <= sz ? (sz - off_type) : 0, &f);
    buf_ch(out, '}');
    return AN_OK;
}

static int emit_go_pcln_query(Buf *out, uint64_t cursor, uint64_t limit,
                              const uint8_t *filter, size_t flen)
{
    if (limit == 0 || limit > 512) limit = 64;
    const uint8_t *sec = NULL;
    size_t sz = 0;
    if (!feature_section_blob(".gopclntab", &sec, &sz) || sz < 72)
        return AN_ERR_NOT_FOUND;
    uint32_t magic = rex_rd32(sec);
    if (magic != 0xfffffff1u && magic != 0xfffffff0u && magic != 0xfffffffa
        && magic != 0xfffffffbu)
        return AN_ERR_NOT_ELF;
    uint64_t nfunc = rex_rd64(sec + 8);
    uint64_t text_start = rex_rd64(sec + 24);
    uint64_t funcname_off = rex_rd64(sec + 32);
    uint64_t pcln_off = rex_rd64(sec + 64);
    if (nfunc > 500000) nfunc = 500000;
    if (funcname_off >= sz || pcln_off >= sz)
        return AN_ERR_ARGS;
    const RexSec *text_sec = find_section_name(".text");
    if ((!text_start || !is_exec_va(text_start)) && text_sec)
        text_start = text_sec->addr;
    if (nfunc > (sz - pcln_off) / 8)
        nfunc = (sz - pcln_off) / 8;
    buf_lit(out, "{\"schema_version\":1,\"source\":\"gopclntab\",\"magic\":");
    buf_hex_str(out, magic);
    buf_lit(out, ",\"items\":[");
    uint64_t emitted = 0, matched = 0;
    int more = 0;
    for (uint64_t i = 0; i < nfunc; ++i) {
        uint64_t ft = pcln_off + i * 8;
        if (ft + 8 > sz) break;
        uint32_t entryoff = rex_rd32(sec + ft);
        uint32_t funcoff = rex_rd32(sec + ft + 4);
        uint64_t fo = pcln_off + funcoff;
        if (fo + 8 > sz) continue;
        int32_t nameoff = (int32_t)rex_rd32(sec + fo + 4);
        if (nameoff < 0 || funcname_off + (uint64_t)nameoff >= sz)
            continue;
        const uint8_t *nm = sec + funcname_off + (uint64_t)nameoff;
        size_t nl = 0;
        while (funcname_off + (uint64_t)nameoff + nl < sz && nm[nl] && nl < 512) nl++;
        if (flen && !(nl >= flen && memmem(nm, nl, filter, flen) != NULL))
            continue;
        if (cursor > 0) { cursor--; matched++; continue; }
        if (emitted >= limit) { more = 1; matched++; continue; }
        if (emitted) buf_ch(out, ',');
        buf_ch(out, '{');
        int f = 1;
        buf_dec_field(out, "index", i, &f);
        buf_str_field(out, "name", nm, nl, &f);
        buf_hex_field(out, "entry", text_start + entryoff, &f);
        buf_hex_field(out, "entry_offset", entryoff, &f);
        buf_ch(out, '}');
        emitted++;
        matched++;
    }
    buf_lit(out, "],\"count\":");
    buf_dec(out, matched);
    buf_lit(out, ",\"stop_reason\":");
    buf_json_cstr(out, more ? "page_limit" : "end", more ? 10 : 3);
    if (more) {
        buf_lit(out, ",\"next_cursor\":");
        buf_hex_str(out, emitted);
    }
    buf_ch(out, '}');
    return AN_OK;
}

static int emit_foreign_query(Buf *out, const uint8_t *path, size_t path_len,
                              uint64_t mode)
{
    if (!path || path_len == 0 || path_len >= 4096) return AN_ERR_ARGS;
    char name[4096];
    memcpy(name, path, path_len); name[path_len] = 0;
    int fd = open(name, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return AN_ERR_IO;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return AN_ERR_NOT_REGULAR; }
    if (st.st_size <= 0 || (uint64_t)st.st_size > (512ull << 20)) { close(fd); return AN_ERR_TRUNCATED; }
    size_t sz = (size_t)st.st_size;
    uint8_t *map = mmap(NULL, sz, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED) return AN_ERR_IO;
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_hex_field(out, "size", sz, &f);
    if (mode == 0) {
        if (sz < 64 || map[0] != 'M' || map[1] != 'Z') { munmap(map, sz); return AN_ERR_NOT_ELF; }
        uint32_t peoff = rex_rd32(map + 60);
        if (peoff > sz || sz - peoff < 24 || memcmp(map + peoff, "PE\0\0", 4) != 0) {
            munmap(map, sz); return AN_ERR_NOT_ELF;
        }
        buf_key(out, "format", &f); buf_json_cstr(out, "PE", 2);
        buf_dec_field(out, "machine", rex_rd16(map + peoff + 4), &f);
        buf_dec_field(out, "sections", rex_rd16(map + peoff + 6), &f);
        buf_hex_field(out, "timestamp", rex_rd32(map + peoff + 8), &f);
        uint16_t chars = rex_rd16(map + peoff + 22);
        buf_hex_field(out, "characteristics", chars, &f);
        buf_bool_field(out, "executable", (chars & 2) != 0, &f);
        buf_bool_field(out, "dll", (chars & 0x2000) != 0, &f);
        if (peoff + 26 <= sz) {
            uint16_t optmagic = rex_rd16(map + peoff + 24);
            buf_hex_field(out, "optional_magic", optmagic, &f);
            buf_key(out, "pe_type", &f);
            buf_json_cstr(out, optmagic == 0x20b ? "PE32+" : optmagic == 0x10b ? "PE32" : "unknown",
                          optmagic == 0x20b ? 5 : optmagic == 0x10b ? 4 : 7);
        }
    } else if (mode == 1) {
        if (sz < 28) { munmap(map, sz); return AN_ERR_NOT_ELF; }
        uint32_t cm = rex_rd32(map);
        const char *sub = NULL;
        int be = 0;
        if (cm == 0xfeedfacf) { sub = "MH_MAGIC_64"; be = 1; }
        else if (cm == 0xcffaedfe) { sub = "MH_CIGAM_64"; }
        else if (cm == 0xfeedface) { sub = "MH_MAGIC"; be = 1; }
        else if (cm == 0xcefaedfe) { sub = "MH_CIGAM"; }
        else { munmap(map, sz); return AN_ERR_NOT_ELF; }
        uint32_t cpu = be ? ((uint32_t)map[4]<<24|(uint32_t)map[5]<<16|(uint32_t)map[6]<<8|map[7]) : rex_rd32(map + 4);
        uint32_t ftype = be ? ((uint32_t)map[12]<<24|(uint32_t)map[13]<<16|(uint32_t)map[14]<<8|map[15]) : rex_rd32(map + 12);
        uint32_t ncmds = be ? ((uint32_t)map[16]<<24|(uint32_t)map[17]<<16|(uint32_t)map[18]<<8|map[19]) : rex_rd32(map + 16);
        buf_key(out, "format", &f); buf_json_cstr(out, "Mach-O", 6);
        buf_key(out, "magic", &f); buf_json_cstr(out, sub, strlen(sub));
        buf_hex_field(out, "cputype", cpu, &f);
        buf_hex_field(out, "filetype", ftype, &f);
        buf_dec_field(out, "ncmds", ncmds, &f);
    } else if (mode == 2) {
        if (sz < 64 || map[0] != 0x7f || map[1] != 'E' || map[2] != 'L' || map[3] != 'F') {
            munmap(map, sz); return AN_ERR_NOT_ELF;
        }
        if (map[4] != 2 || map[5] != 1 || rex_rd16(map + 18) != 183) {
            munmap(map, sz); return AN_ERR_UNSUPPORTED;
        }
        buf_key(out, "format", &f); buf_json_cstr(out, "ELF64-AArch64", 13);
        buf_key(out, "endian", &f); buf_json_cstr(out, "little", 6);
        buf_dec_field(out, "elf_type", rex_rd16(map + 16), &f);
        buf_hex_field(out, "entry", rex_rd64(map + 24), &f);
        buf_dec_field(out, "phnum", rex_rd16(map + 56), &f);
        buf_dec_field(out, "shnum", rex_rd16(map + 60), &f);
    } else if (mode == 3) {
        buf_key(out, "format", &f); buf_json_cstr(out, "raw", 3);
        size_t show = sz < 16 ? sz : 16;
        buf_key(out, "magic_hex", &f);
        buf_ch(out, '"');
        static const char hx[] = "0123456789abcdef";
        for (size_t i = 0; i < show; ++i) {
            buf_ch(out, hx[map[i] >> 4]);
            buf_ch(out, hx[map[i] & 15]);
        }
        buf_ch(out, '"');
    } else {
        munmap(map, sz); return AN_ERR_ARGS;
    }
    buf_ch(out, '}');
    munmap(map, sz);
    return AN_OK;
}

/* Core-dump structured view with bounded stack scan. */
static void core_add_thread(Buf *out, int *first_thread, const uint8_t *desc, uint64_t dsz)
{
    if (dsz < 112) return;
    if (!*first_thread) buf_ch(out, ',');
    *first_thread = 0;
    buf_ch(out, '{');
    int f = 1;
    buf_i64_field(out, "pid", (int32_t)rex_rd32(desc + 32), &f);
    buf_i64_field(out, "ppid", (int32_t)rex_rd32(desc + 36), &f);
    buf_dec_field(out, "cursig", rex_rd16(desc + 12), &f);
    if (dsz >= 112 + 27 * 8) {
        static const char *rn[27] = { "r15","r14","r13","r12","rbp","rbx","r11","r10","r9","r8","rax","rcx","rdx","rsi","rdi","orig_rax","rip","cs","eflags","rsp","ss","fs_base","gs_base","ds","es","fs","gs" };
        buf_key(out, "regs", &f);
        buf_ch(out, '{');
        int rf = 1;
        for (int i = 0; i < 27; ++i)
            buf_hex_field(out, rn[i], rex_rd64(desc + 112 + (uint64_t)i * 8), &rf);
        buf_ch(out, '}');
    }
    buf_ch(out, '}');
}

static int emit_core_query(Buf *out)
{
    if (G.e_type != 4) return AN_ERR_ARGS;
    load_phdrs();
    int first_thread = 1;
    uint64_t nthreads = 0;
    buf_lit(out, "{\"schema_version\":1,\"threads\":[");
    /* First pass: threads and mappings and auxv. */
    struct { uint64_t start, end, off; char path[256]; } maps[256];
    size_t nmaps = 0;
    uint64_t auxv[128][2];
    size_t nauxv = 0;
    uint64_t first_rip = 0, first_rsp = 0;
    for (uint32_t pi = 0; G.ph_valid && pi < G.phnum; ++pi) {
        const RexPhdr *ph = &G.phdrs[pi];
        if (ph->type != 4 || ph->off > G.size || ph->filesz > G.size - ph->off) continue;
        const uint8_t *p = G.map + ph->off;
        uint64_t at = 0, psz = ph->filesz;
        while (at + 12 <= psz) {
            uint32_t namesz = rex_rd32(p + at), descsz = rex_rd32(p + at + 4), type = rex_rd32(p + at + 8);
            uint64_t noff = at + 12;
            uint64_t doff = at + ((12 + (uint64_t)namesz + 3) & ~3ull);
            uint64_t dnext = doff + (((uint64_t)descsz + 3) & ~3ull);
            if (namesz > psz || descsz > psz || noff > psz || namesz > psz - noff
                || doff > psz || descsz > psz - doff) break;
            const uint8_t *owner = p + noff;
            size_t ol = namesz;
            while (ol && owner[ol - 1] == 0) ol--;
            const uint8_t *desc = p + doff;
            if (ol == 4 && memcmp(owner, "CORE", 4) == 0) {
                if (type == 1 && nthreads < 64) {
                    core_add_thread(out, &first_thread, desc, descsz);
                    if (descsz >= 112 + 27 * 8 && first_rip == 0) {
                        first_rip = rex_rd64(desc + 112 + 16 * 8);
                        first_rsp = rex_rd64(desc + 112 + 19 * 8);
                    }
                    nthreads++;
                } else if (type == 0x46494c45u && descsz >= 8 && nmaps < 256) {
                    uint64_t nf = rex_rd64(desc);
                    if (nf > 256) nf = 256;
                    if (8 + nf * 24 <= descsz) {
                        uint64_t sp = 8 + nf * 24;
                        for (uint64_t i = 0; i < nf; ++i) {
                            const uint8_t *fe = desc + 8 + i * 24;
                            size_t p0 = (size_t)sp;
                            while (sp < descsz && desc[sp]) sp++;
                            if (sp >= descsz) break;
                            maps[nmaps].start = rex_rd64(fe);
                            maps[nmaps].end = rex_rd64(fe + 8);
                            maps[nmaps].off = rex_rd64(fe + 16);
                            size_t pl = sp - p0;
                            if (pl >= sizeof maps[nmaps].path) pl = sizeof maps[nmaps].path - 1;
                            memcpy(maps[nmaps].path, desc + p0, pl);
                            maps[nmaps].path[pl] = 0;
                            nmaps++;
                            sp++;
                        }
                    }
                } else if (type == 6 && descsz >= 16 && nauxv < 128) {
                    size_t n = descsz / 16;
                    for (size_t i = 0; i < n && nauxv < 128; ++i) {
                        auxv[nauxv][0] = rex_rd64(desc + i * 16);
                        auxv[nauxv][1] = rex_rd64(desc + i * 16 + 8);
                        nauxv++;
                        if (auxv[nauxv - 1][0] == 0) break;
                    }
                }
            }
            at = dnext;
        }
    }
    buf_lit(out, "],\"mappings\":[");
    for (size_t i = 0; i < nmaps; ++i) {
        if (i) buf_ch(out, ',');
        buf_ch(out, '{'); int f = 1;
        buf_hex_field(out, "start", maps[i].start, &f);
        buf_hex_field(out, "end", maps[i].end, &f);
        buf_hex_field(out, "file_offset", maps[i].off, &f);
        buf_str_field(out, "path", (const uint8_t *)maps[i].path, strlen(maps[i].path), &f);
        buf_ch(out, '}');
    }
    buf_lit(out, "],\"auxv\":[");
    for (size_t i = 0; i < nauxv; ++i) {
        if (i) buf_ch(out, ',');
        buf_ch(out, '{'); int f = 1;
        buf_dec_field(out, "type", auxv[i][0], &f);
        buf_hex_field(out, "value", auxv[i][1], &f);
        buf_ch(out, '}');
    }
    buf_lit(out, "],\"backtrace\":{");
    int bf = 1;
    buf_key(out, "method", &bf); buf_json_cstr(out, "stack_scan", 10);
    buf_key(out, "unwind_status", &bf); buf_json_cstr(out, "partial", 7);
    buf_key(out, "frames", &bf);
    buf_ch(out, '[');
    uint64_t nframes = 0;
    if (first_rip) {
        buf_ch(out, '{');
        int ff = 1;
        buf_hex_field(out, "addr", first_rip, &ff);
        buf_key(out, "source", &ff); buf_json_cstr(out, "rip", 3);
        buf_ch(out, '}');
        nframes++;
    }
    if (first_rsp) {
        uint64_t off = 0, span = 0;
        if (lookup_va_kind(first_rsp, &off, &span) == AN_OK && off < G.size) {
            if (span > 512) span = 512;
            for (uint64_t i = 0; i + 8 <= span && nframes < 32; i += 8) {
                uint64_t cand = rex_rd64(G.map + off + i);
                if (!cand || cand == first_rip) continue;
                int in_exec = 0;
                for (uint32_t pi = 0; G.ph_valid && pi < G.phnum; ++pi) {
                    const RexPhdr *ph = &G.phdrs[pi];
                    if (ph->type == 1 && (ph->flags & 1) && cand >= ph->vaddr
                        && cand - ph->vaddr < ph->memsz) { in_exec = 1; break; }
                }
                if (!in_exec) continue;
                int found_map = 0;
                for (size_t mi = 0; mi < nmaps; ++mi)
                    if (cand >= maps[mi].start && cand < maps[mi].end) { found_map = 1; break; }
                if (!found_map) continue;
                buf_ch(out, ',');
                buf_ch(out, '{');
                int ff = 1;
                buf_hex_field(out, "addr", cand, &ff);
                buf_key(out, "source", &ff); buf_json_cstr(out, "stack_scan", 10);
                buf_hex_field(out, "stack_offset", i, &ff);
                buf_ch(out, '}');
                nframes++;
            }
        }
    }
    buf_lit(out, "],\"frame_count\":");
    buf_dec(out, nframes);
    buf_ch(out, '}');
    int top = 0;
    buf_key(out, "thread_count", &top);
    buf_dec(out, nthreads);
    buf_ch(out, '}');
    return AN_OK;
}

static int emit_debuginfo_query(Buf *out)
{
    load_sections();
    ensure_debug_file();
    ensure_alt_debug_file();
    char hex[128];
    int has_bid = debug_find_build_id(hex);
    const RexSec *dl = find_section_name(".gnu_debuglink");
    const RexSec *al = find_section_name(".gnu_debugaltlink");
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_bool_field(out, "build_id_present", has_bid, &f);
    if (has_bid) {
        buf_key(out, "build_id", &f);
        buf_json_cstr(out, hex, strlen(hex));
    }
    buf_bool_field(out, "has_debuglink", dl != NULL, &f);
    buf_bool_field(out, "has_debugaltlink", al != NULL, &f);
    buf_bool_field(out, "opt_in", getenv("REX_DEBUGINFOD") != NULL
                   || getenv("REX_DEBUGINFOD_DIR") != NULL, &f);
    buf_bool_field(out, "debug_valid", G.dbg_valid, &f);
    buf_bool_field(out, "alt_valid", G.dbg_alt_valid, &f);
    buf_bool_field(out, "dwo_valid", G.dwo_valid, &f);
    if (G.dbg_alt_name[0])
        buf_str_field(out, "alt_name", (const uint8_t *)G.dbg_alt_name,
                      strlen(G.dbg_alt_name), &f);
    if (dbg_source_kind[0]) {
        buf_key(out, "source", &f);
        buf_json_cstr(out, dbg_source_kind, strlen(dbg_source_kind));
        buf_str_field(out, "path", (const uint8_t *)dbg_source_path,
                      strlen(dbg_source_path), &f);
    }
    buf_ch(out, '}');
    return AN_OK;
}

/* P4/P5: build diff, copy-only patch preview/apply, annotations, cache GC. */

typedef struct {
    char name[160];
    uint64_t addr, size, hash;
    uint8_t *bytes;
    size_t nbytes;
} DiffFunc;

static uint64_t feature_hash64(const uint8_t *p, size_t n)
{
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 1099511628211ull; }
    return h;
}

static int diff_blob_va(const uint8_t *map, size_t sz, uint64_t va,
                        uint64_t *off_out, uint64_t *span_out)
{
    if (sz < 64 || map[0] != 0x7f || map[1] != 'E' || map[2] != 'L' || map[3] != 'F')
        return 0;
    uint64_t phoff = rex_rd64(map + 32);
    uint16_t phent = rex_rd16(map + 54), phnum = rex_rd16(map + 56);
    if (phoff <= sz && phent == 56 && phnum && phoff <= sz - (uint64_t)phnum * 56) {
        for (uint16_t i = 0; i < phnum; ++i) {
            const uint8_t *ph = map + phoff + (uint64_t)i * 56;
            if (rex_rd32(ph) != 1) continue;
            uint64_t off = rex_rd64(ph + 8), v = rex_rd64(ph + 16);
            uint64_t fsz = rex_rd64(ph + 32), msz = rex_rd64(ph + 40);
            if (fsz > msz || off > sz || fsz > sz - off) continue;
            if (va >= v && va - v < fsz) {
                uint64_t rel = va - v;
                if (span_out) *span_out = fsz - rel;
                if (off_out) *off_out = off + rel;
                return 1;
            }
        }
    }
    RexSec *secs = NULL;
    uint32_t shnum = 0;
    if (!parse_sections_blob(map, sz, rex_rd64(map + 40), rex_rd16(map + 58),
                             rex_rd16(map + 60), rex_rd16(map + 62), &secs, &shnum))
        return 0;
    int etrel = rex_rd16(map + 16) == 1;
    if (etrel) etrel_assign_section_addrs(secs, shnum);
    int ok = 0;
    for (uint32_t i = 0; i < shnum; ++i) {
        const RexSec *s = &secs[i];
        if (!(s->flags & 2) || s->type == 0 || s->type == 8) continue;
        if (s->off > sz || s->size > sz - s->off) continue;
        if (va >= s->addr && va - s->addr < s->size) {
            uint64_t rel = va - s->addr;
            if (off_out) *off_out = s->off + rel;
            if (span_out) *span_out = s->size - rel;
            ok = 1; break;
        }
    }
    free(secs);
    return ok;
}

static int diff_parse_funcs(const uint8_t *map, size_t sz, const char *filter_path,
                            int use_global, DiffFunc **out_arr, size_t *out_n)
{
    DiffFunc *arr = NULL;
    size_t n = 0, cap = 0;
    if (use_global) {
        ensure_funcs_loaded();
        for (size_t i = 0; i < G.nfuncs && n < 1024; ++i) {
            const RexFunc *f = &G.funcs[i];
            if (!(f->source & FUNC_SRC_SYMBOL) || !f->name || f->name_len == 0) continue;
            uint64_t off = 0, span = 0;
            if (!va_to_file(f->addr, &off, &span) || span == 0) continue;
            size_t nb = f->end > f->addr && f->end - f->addr < 8192
                ? (size_t)(f->end - f->addr) : (span < 256 ? (size_t)span : 256);
            if (nb > span) nb = (size_t)span;
            if (n == cap) {
                size_t nc = cap ? cap * 2 : 128;
                DiffFunc *na = realloc(arr, nc * sizeof *na);
                if (!na) break;
                arr = na; cap = nc;
            }
            DiffFunc *d = &arr[n++];
            memset(d, 0, sizeof *d);
            size_t nl = f->name_len < sizeof d->name - 1 ? f->name_len : sizeof d->name - 1;
            memcpy(d->name, f->name, nl); d->name[nl] = 0;
            d->addr = f->addr;
            d->size = f->end > f->addr ? f->end - f->addr : nb;
            d->nbytes = nb;
            d->bytes = malloc(nb ? nb : 1);
            if (!d->bytes) { n--; break; }
            memcpy(d->bytes, G.map + off, nb);
            d->hash = feature_hash64(d->bytes, nb);
        }
        *out_arr = arr; *out_n = n;
        return 1;
    }
    (void)filter_path;
    if (sz < 64 || map[0] != 0x7f || map[1] != 'E' || map[2] != 'L' || map[3] != 'F')
        return 0;
    RexSec *secs = NULL;
    uint32_t shnum = 0;
    if (!parse_sections_blob(map, sz, rex_rd64(map + 40), rex_rd16(map + 58),
                             rex_rd16(map + 60), rex_rd16(map + 62), &secs, &shnum)) {
        *out_arr = NULL; *out_n = 0;
        return 1;
    }
    int etrel = rex_rd16(map + 16) == 1;
    if (etrel) etrel_assign_section_addrs(secs, shnum);
    int cls = map[4];
    size_t syment_ext = cls == 1 ? 16 : 24;
    for (uint32_t si = 0; si < shnum && n < 1024; ++si) {
        const RexSec *ss = &secs[si];
        if ((ss->type != 2 && ss->type != 11) || ss->entsize != syment_ext
            || ss->off > sz || ss->size > sz - ss->off) continue;
        const RexSec *str = ss->link < shnum ? &secs[ss->link] : NULL;
        if (!str || str->type != 3 || str->off > sz || str->size > sz - str->off) continue;
        uint64_t cnt = ss->size / syment_ext;
        if (cnt > 100000) cnt = 100000;
        for (uint64_t i = 0; i < cnt && n < 1024; ++i) {
            const uint8_t *sp = map + ss->off + i * syment_ext;
            uint8_t info, ty;
            uint16_t shndx;
            uint64_t val, siz;
            uint32_t no;
            if (cls == 1) {
                no = rex_rd32(sp);
                val = rex_rd32(sp + 4);
                siz = rex_rd32(sp + 8);
                info = sp[12];
                shndx = rex_rd16(sp + 14);
            } else {
                no = rex_rd32(sp);
                info = sp[4];
                shndx = rex_rd16(sp + 6);
                val = rex_rd64(sp + 8);
                siz = rex_rd64(sp + 16);
            }
            ty = info & 15;
            if (ty != 2 && ty != 10) continue;
            if (!shndx || shndx >= shnum) continue;
            uint64_t addr = (etrel && (secs[shndx].flags & 2)) ? secs[shndx].addr + val : val;
            if (!addr) continue;
            const uint8_t *nm = NULL; size_t nl = 0;
            if (no < str->size) {
                const uint8_t *q = map + str->off + no;
                size_t rest = (size_t)(str->size - no);
                const uint8_t *z = memchr(q, 0, rest);
                nl = z ? (size_t)(z - q) : rest;
                nm = q;
            }
            if (!nm || nl == 0) continue;
            uint64_t off = 0, span = 0;
            if (!diff_blob_va(map, sz, addr, &off, &span)) continue;
            size_t nb = siz && siz < 8192 ? (size_t)siz : (span < 256 ? (size_t)span : 256);
            if (nb > span) nb = (size_t)span;
            if (!nb) continue;
            if (n == cap) {
                size_t nc = cap ? cap * 2 : 128;
                DiffFunc *na = realloc(arr, nc * sizeof *na);
                if (!na) break;
                arr = na; cap = nc;
            }
            DiffFunc *d = &arr[n++];
            memset(d, 0, sizeof *d);
            size_t cl = nl < sizeof d->name - 1 ? nl : sizeof d->name - 1;
            char tmpname[160];
            memcpy(tmpname, nm, cl); tmpname[cl] = 0;
            int duplicate = 0;
            for (size_t di = 0; di < n; ++di)
                if (strcmp(arr[di].name, tmpname) == 0) { duplicate = 1; break; }
            if (duplicate) continue;
            memcpy(d->name, nm, cl); d->name[cl] = 0;
            d->addr = addr; d->size = siz; d->nbytes = nb;
            d->bytes = malloc(nb);
            if (!d->bytes) { n--; break; }
            memcpy(d->bytes, map + off, nb);
            d->hash = feature_hash64(d->bytes, nb);
        }
    }
    free(secs);
    *out_arr = arr; *out_n = n;
    return 1;
}

static int emit_diff_query(Buf *out, const uint8_t *pathb, size_t pathb_len,
                           uint64_t cursor, uint64_t limit)
{
    if (limit == 0 || limit > 512) limit = 64;
    if (!pathb || pathb_len == 0 || pathb_len >= 4096) return AN_ERR_ARGS;
    char bp[4096];
    memcpy(bp, pathb, pathb_len); bp[pathb_len] = 0;
    int fd = open(bp, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return AN_ERR_IO;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0
        || (uint64_t)st.st_size > (512ull << 20)) { close(fd); return AN_ERR_NOT_REGULAR; }
    size_t bsz = (size_t)st.st_size;
    uint8_t *bmap = mmap(NULL, bsz, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (bmap == MAP_FAILED) return AN_ERR_IO;
    DiffFunc *fa = NULL, *fb = NULL;
    size_t na = 0, nb = 0;
    diff_parse_funcs(G.map, (size_t)G.size, NULL, 1, &fa, &na);
    diff_parse_funcs(bmap, bsz, bp, 0, &fb, &nb);
    uint64_t *dups = calloc(nb ? nb : 1, sizeof *dups);
    if (dups) {
        for (size_t i = 0; i < nb; ++i)
            for (size_t j = i + 1; j < nb; ++j)
                if (fb[i].nbytes == fb[j].nbytes && fb[i].hash == fb[j].hash
                    && memcmp(fb[i].bytes, fb[j].bytes, fb[i].nbytes) == 0)
                    dups[i] = dups[j] = 1;
    }
    uint8_t *amatched = calloc(na ? na : 1, 1);
    uint8_t *bmatched = calloc(nb ? nb : 1, 1);
    for (size_t i = 0; i < na && amatched; ++i) {
        for (size_t j = 0; j < nb; ++j) {
            if (!bmatched[j] && strcmp(fa[i].name, fb[j].name) == 0) {
                amatched[i] = 1; bmatched[j] = 1; break;
            }
        }
    }
    uint64_t eq = 0, changed = 0, onlya = 0, onlyb = 0;
    for (size_t i = 0; i < na; ++i) {
        int found = 0;
        for (size_t j = 0; j < nb; ++j) {
            if (strcmp(fa[i].name, fb[j].name) == 0) { found = 1; break; }
        }
        if (!found) continue;
        size_t j = 0;
        for (; j < nb; ++j) if (strcmp(fa[i].name, fb[j].name) == 0) break;
        size_t mb = fa[i].nbytes < fb[j].nbytes ? fa[i].nbytes : fb[j].nbytes;
        if (mb && fa[i].bytes && fb[j].bytes
            && memcmp(fa[i].bytes, fb[j].bytes, mb) == 0
            && (fa[i].size == fb[j].size || fa[i].size == 0 || fb[j].size == 0)) eq++;
        else changed++;
    }
    for (size_t i = 0; i < na; ++i) if (!amatched || !amatched[i]) onlya++;
    for (size_t j = 0; j < nb; ++j) if (!bmatched || !bmatched[j]) onlyb++;
    uint64_t total = na + onlyb;
    uint64_t start = cursor < total ? cursor : total;
    uint64_t end = start + limit;
    if (end > total) end = total;
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_dec_field(out, "a_functions", na, &f);
    buf_dec_field(out, "b_functions", nb, &f);
    buf_dec_field(out, "equivalent", eq, &f);
    buf_dec_field(out, "changed", changed, &f);
    buf_dec_field(out, "only_a", onlya, &f);
    buf_dec_field(out, "only_b", onlyb, &f);
    buf_lit(out, ",\"items\":[");
    uint64_t emitted = 0;
    for (uint64_t idx = start; idx < end; ++idx) {
        if (emitted) buf_ch(out, ',');
        emitted++;
        buf_ch(out, '{');
        int it = 1;
        if (idx < na) {
            size_t i = (size_t)idx;
            size_t j = nb;
            for (size_t k = 0; k < nb; ++k) if (strcmp(fa[i].name, fb[k].name) == 0) { j = k; break; }
            buf_key(out, "name", &it); buf_json_cstr(out, fa[i].name, strlen(fa[i].name));
            buf_hex_field(out, "a_addr", fa[i].addr, &it);
            buf_dec_field(out, "a_size", fa[i].size, &it);
            if (j < nb) {
                buf_hex_field(out, "b_addr", fb[j].addr, &it);
                buf_dec_field(out, "b_size", fb[j].size, &it);
                size_t mb = fa[i].nbytes < fb[j].nbytes ? fa[i].nbytes : fb[j].nbytes;
                int same_bytes = mb && fa[i].bytes && fb[j].bytes
                    && memcmp(fa[i].bytes, fb[j].bytes, mb) == 0;
                int same_size = fa[i].size == fb[j].size || fa[i].size == 0 || fb[j].size == 0;
                const char *m = same_bytes && same_size ? "exact_bytes"
                    : (same_bytes ? "exact_prefix" : (!same_size ? "layout_changed" : "code_changed"));
                buf_key(out, "match", &it); buf_json_cstr(out, m, strlen(m));
                if (same_bytes && dups && dups[j]) buf_bool_field(out, "non_unique", 1, &it);
                if (fa[i].addr != fb[j].addr) buf_bool_field(out, "relocated", 1, &it);
            } else {
                buf_key(out, "match", &it); buf_json_cstr(out, "only_a", 6);
            }
        } else {
            size_t want = (size_t)(idx - na), seen = 0, j = nb;
            for (size_t k = 0; k < nb; ++k) {
                if (bmatched && bmatched[k]) continue;
                if (seen++ == want) { j = k; break; }
            }
            if (j == nb) continue;
            buf_key(out, "name", &it); buf_json_cstr(out, fb[j].name, strlen(fb[j].name));
            buf_hex_field(out, "b_addr", fb[j].addr, &it);
            buf_dec_field(out, "b_size", fb[j].size, &it);
            int dup = dups && dups[j];
            buf_key(out, "match", &it); buf_json_cstr(out, "only_b", 6);
            if (dup) buf_bool_field(out, "non_unique", 1, &it);
        }
        buf_ch(out, '}');
    }
    buf_lit(out, "],\"stop_reason\":");
    buf_json_cstr(out, end < total ? "page_limit" : "end", end < total ? 10 : 3);
    if (end < total) {
        buf_lit(out, ",\"next_cursor\":");
        buf_hex_str(out, end);
    }
    buf_ch(out, '}');
    free(dups); free(amatched); free(bmatched);
    for (size_t i = 0; i < na; ++i) free(fa[i].bytes);
    for (size_t i = 0; i < nb; ++i) free(fb[i].bytes);
    free(fa); free(fb);
    munmap(bmap, bsz);
    return AN_OK;
}

static int patch_hex_nibble(uint8_t c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int patch_decode_hex(const uint8_t *hex, size_t n, uint8_t **out, size_t *outn)
{
    if (!hex || n == 0 || (n & 1) || n / 2 > 4096) return 0;
    uint8_t *b = malloc(n / 2);
    if (!b) return 0;
    for (size_t i = 0; i < n / 2; ++i) {
        int a = patch_hex_nibble(hex[i * 2]), c = patch_hex_nibble(hex[i * 2 + 1]);
        if (a < 0 || c < 0) { free(b); return 0; }
        b[i] = (uint8_t)((a << 4) | c);
    }
    *out = b; *outn = n / 2;
    return 1;
}

static void patch_hex_str(Buf *out, const uint8_t *b, size_t n)
{
    static const char hx[] = "0123456789abcdef";
    buf_ch(out, '"');
    for (size_t i = 0; i < n; ++i) {
        buf_ch(out, hx[b[i] >> 4]);
        buf_ch(out, hx[b[i] & 15]);
    }
    buf_ch(out, '"');
}

static uint64_t patch_token(uint64_t dev, uint64_t ino, uint64_t size,
                            int64_t mt_sec, int64_t mt_ns, int64_t ct_sec, int64_t ct_ns,
                            uint64_t va, const uint8_t *oldb, size_t oldn,
                            const uint8_t *newb, size_t newn)
{
    uint64_t h = 1469598103934665603ull;
    uint64_t vals[8] = { dev, ino, size, (uint64_t)mt_sec, (uint64_t)mt_ns,
                         (uint64_t)ct_sec, (uint64_t)ct_ns, va };
    for (int i = 0; i < 8; ++i) { h ^= vals[i]; h *= 1099511628211ull; }
    for (size_t i = 0; i < oldn; ++i) { h ^= oldb[i]; h *= 1099511628211ull; }
    h ^= 0x9e3779b97f4a7c15ull; h *= 1099511628211ull;
    for (size_t i = 0; i < newn; ++i) { h ^= newb[i]; h *= 1099511628211ull; }
    return h;
}

static void patch_disasm(Buf *out, const uint8_t *bytes, size_t n, uint64_t va)
{
    csh h = 0;
    buf_ch(out, '[');
    if (n && cs_open(CS_ARCH_X86, CS_MODE_64, &h) == CS_ERR_OK) {
        cs_option(h, CS_OPT_SYNTAX, CS_OPT_SYNTAX_INTEL);
        cs_insn *insn = NULL;
        size_t count = cs_disasm(h, bytes, n, va, 0, &insn);
        size_t show = count < 4 ? count : 4;
        for (size_t i = 0; i < show; ++i) {
            if (i) buf_ch(out, ',');
            Buf tmp = {0};
            if (insn[i].mnemonic[0]) buf_put(&tmp, (const uint8_t *)insn[i].mnemonic, strlen(insn[i].mnemonic));
            if (insn[i].op_str[0]) {
                if (tmp.len) buf_ch(&tmp, ' ');
                buf_put(&tmp, (const uint8_t *)insn[i].op_str, strlen(insn[i].op_str));
            }
            buf_json_str(out, tmp.data ? tmp.data : (const uint8_t *)"", tmp.len);
            free(tmp.data);
        }
        if (count) cs_free(insn, count);
        cs_close(&h);
    }
    buf_ch(out, ']');
}

static int emit_patch_preview(Buf *out, uint64_t va, const uint8_t *name, size_t name_len)
{
    uint8_t *newb = NULL; size_t newn = 0;
    if (!patch_decode_hex(name, name_len, &newb, &newn)) return AN_ERR_ARGS;
    uint64_t off = 0, span = 0;
    if (lookup_va_kind(va, &off, &span) != AN_OK || off > G.size || newn > G.size - off) {
        free(newb); return AN_ERR_UNMAPPED;
    }
    const uint8_t *oldb = G.map + off;
    uint64_t tok = patch_token(G.identity_dev, G.identity_ino, G.size,
                               G.identity_mtime_sec, G.identity_mtime_nsec,
                               G.identity_ctime_sec, G.identity_ctime_nsec,
                               va, oldb, newn, newb, newn);
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_hex_field(out, "token", tok, &f);
    buf_hex_field(out, "va", va, &f);
    buf_hex_field(out, "file_offset", off, &f);
    buf_dec_field(out, "length", newn, &f);
    buf_bool_field(out, "same_size", 1, &f);
    buf_key(out, "old_hex", &f); patch_hex_str(out, oldb, newn);
    buf_key(out, "new_hex", &f); patch_hex_str(out, newb, newn);
    buf_key(out, "byte_diff", &f); buf_ch(out, '[');
    size_t nd = 0;
    for (size_t i = 0; i < newn; ++i) {
        if (oldb[i] == newb[i]) continue;
        if (nd++) buf_ch(out, ',');
        buf_ch(out, '{'); int df = 1;
        buf_dec_field(out, "offset", i, &df);
        buf_hex_field(out, "old", oldb[i], &df);
        buf_hex_field(out, "new", newb[i], &df);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_key(out, "disasm_before", &f); patch_disasm(out, oldb, newn, va);
    buf_key(out, "disasm_after", &f); patch_disasm(out, newb, newn, va);
    buf_key(out, "pseudocode_before", &f); patch_disasm(out, oldb, newn, va);
    buf_key(out, "pseudocode_after", &f); patch_disasm(out, newb, newn, va);
    buf_bool_field(out, "pseudocode_changed", memcmp(oldb, newb, newn) != 0, &f);
    buf_ch(out, '}');
    free(newb);
    return AN_OK;
}

static int emit_patch_apply(Buf *out, uint64_t va, const uint8_t *name, size_t name_len)
{
    /* name = new_hex|out_path|token_hex */
    const uint8_t *b1 = memchr(name, '|', name_len);
    if (!b1) return AN_ERR_ARGS;
    const uint8_t *rest = b1 + 1;
    size_t rest_len = name_len - (size_t)(rest - name);
    const uint8_t *b2 = memchr(rest, '|', rest_len);
    if (!b2) return AN_ERR_ARGS;
    size_t hexn = (size_t)(b1 - name);
    size_t outn = (size_t)(b2 - rest);
    const uint8_t *tokp = b2 + 1;
    size_t toklen = rest_len - outn - 1;
    if (outn == 0 || outn >= 4096 || toklen == 0 || toklen > 32) return AN_ERR_ARGS;
    char outp[4096];
    memcpy(outp, rest, outn); outp[outn] = 0;
    if (outp[0] != '/') return AN_ERR_ARGS;
    char tokbuf[40];
    memcpy(tokbuf, tokp, toklen); tokbuf[toklen] = 0;
    char *endp = NULL;
    uint64_t want_tok = strtoull(tokbuf, &endp, 16);
    if (!endp || *endp) return AN_ERR_ARGS;
    uint8_t *newb = NULL; size_t newn = 0;
    if (!patch_decode_hex(name, hexn, &newb, &newn)) return AN_ERR_ARGS;
    uint64_t off = 0, span = 0;
    if (lookup_va_kind(va, &off, &span) != AN_OK || off > G.size || newn > G.size - off) {
        free(newb); return AN_ERR_UNMAPPED;
    }
    const uint8_t *oldb = G.map + off;
    uint64_t calc = patch_token(G.identity_dev, G.identity_ino, G.size,
                                G.identity_mtime_sec, G.identity_mtime_nsec,
                                G.identity_ctime_sec, G.identity_ctime_nsec,
                                va, oldb, newn, newb, newn);
    if (calc != want_tok) { free(newb); return AN_ERR_STALE; }
    struct stat ost;
    if (lstat(outp, &ost) == 0) { free(newb); return AN_ERR_EXISTS; }
    char tmp[4096 + 64];
    int tn = snprintf(tmp, sizeof tmp, "%s.rex-tmp.%u", outp, (unsigned)getpid());
    if (tn <= 0 || (size_t)tn >= sizeof tmp) { free(newb); return AN_ERR_ARGS; }
    int in = open(G.path, O_RDONLY | O_CLOEXEC);
    if (in < 0) { free(newb); return AN_ERR_IO; }
    int of = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (of < 0) { close(in); free(newb); return AN_ERR_IO; }
    uint8_t buf[65536];
    int failed = 0;
    size_t copied = 0;
    for (;;) {
        ssize_t r = read(in, buf, sizeof buf);
        if (r < 0) { if (errno == EINTR) continue; failed = 1; break; }
        if (r == 0) break;
        size_t wr = 0;
        while (wr < (size_t)r) {
            ssize_t w = write(of, buf + wr, (size_t)r - wr);
            if (w < 0) { if (errno == EINTR) continue; failed = 1; break; }
            wr += (size_t)w;
        }
        if (failed) break;
        copied += (size_t)r;
    }
    if (!failed && copied != (size_t)G.size) failed = 1;
    if (!failed && pwrite(of, newb, newn, (off_t)off) != (ssize_t)newn) failed = 1;
    if (!failed && fsync(of) != 0) failed = 1;
    if (G.identity_size) fchmod(of, 0644);
    if (close(of) != 0) failed = 1;
    close(in);
    if (!failed) {
        if (link(tmp, outp) != 0) failed = 1;
        unlink(tmp);
    } else {
        unlink(tmp);
    }
    if (failed) { free(newb); return AN_ERR_PATCH; }
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_bool_field(out, "applied", 1, &f);
    buf_hex_field(out, "va", va, &f);
    buf_dec_field(out, "length", newn, &f);
    buf_bool_field(out, "source_unchanged", 1, &f);
    buf_bool_field(out, "size_unchanged", 1, &f);
    buf_key(out, "out", &f); buf_json_cstr(out, outp, strlen(outp));
    buf_hex_field(out, "token", calc, &f);
    buf_ch(out, '}');
    free(newb);
    return AN_OK;
}

/* Annotation/project store (TSV keyed by image identity). */
typedef struct {
    uint64_t va;
    uint8_t kind;
    char text[1024];
} NoteRec;

static int notes_path_mode(char *out, size_t cap, int create)
{
    char dir[3072];
    const char *proj = getenv("REX_PROJECT_DIR");
    if (proj && *proj) snprintf(dir, sizeof dir, "%s", proj);
    else graph_cache_dir(dir, sizeof dir);
    if (create && !graph_mkdir_p(dir)) return 0;
    if (!G.path_len || G.path_len >= 4096) return 0;
    uint64_t h = graph_path_hash((const uint8_t *)G.path, G.path_len);
    snprintf(out, cap, "%s/notes-%016llx.tsv", dir, (unsigned long long)h);
    return 1;
}

static int notes_path(char *out, size_t cap)
{
    return notes_path_mode(out, cap, 1);
}

static int notes_load(const char *path, NoteRec **arr, size_t *n_out,
                      int *stale_out, uint64_t *gen_out)
{
    *arr = NULL; *n_out = 0; *stale_out = 0;
    uint64_t gen = 1469598103934665603ull;
    uint64_t vals[6] = { G.identity_dev, G.identity_ino, G.size,
                         (uint64_t)G.identity_mtime_sec, (uint64_t)G.identity_mtime_nsec,
                         (uint64_t)G.identity_ctime_nsec };
    for (int i = 0; i < 6; ++i) { gen ^= vals[i]; gen *= 1099511628211ull; }
    if (gen_out) *gen_out = gen;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 1;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 0 || st.st_size > (512 << 10)) { close(fd); return 1; }
    size_t sz = (size_t)st.st_size;
    char *buf = malloc(sz + 1);
    if (!buf) { close(fd); return 1; }
    size_t got = 0;
    while (got < sz) {
        ssize_t r = read(fd, buf + got, sz - got);
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(fd);
    buf[got] = 0;
    if (got < 8 || strncmp(buf, "#rexid\t", 7) != 0) {
        *stale_out = 1; free(buf); return 1;
    }
    char *nl = strchr(buf, '\n');
    if (!nl) { *stale_out = 1; free(buf); return 1; }
    unsigned long long dev = 0, ino = 0, fsz = 0;
    long long mts = 0, mtn = 0, cts = 0, ctn = 0;
    if (sscanf(buf + 7, "%llu\t%llu\t%llu\t%lld\t%lld\t%lld\t%lld",
               &dev, &ino, &fsz, &mts, &mtn, &cts, &ctn) != 7
        || dev != (unsigned long long)G.identity_dev
        || ino != (unsigned long long)G.identity_ino
        || fsz != (unsigned long long)G.size
        || mts != (long long)G.identity_mtime_sec
        || mtn != (long long)G.identity_mtime_nsec
        || cts != (long long)G.identity_ctime_sec
        || ctn != (long long)G.identity_ctime_nsec) {
        *stale_out = 1; free(buf); return 1;
    }
    size_t cap = 0, n = 0;
    NoteRec *list = NULL;
    char *line = nl + 1;
    while (*line && n < 2048) {
        char *e = strchr(line, '\n');
        if (e) *e = 0;
        int kind = 0;
        unsigned long long va = 0;
        if (sscanf(line, "%d\t%llx\t", &kind, &va) == 2) {
            char *t = strchr(line, '\t');
            t = t ? strchr(t + 1, '\t') : NULL;
            if (t && kind >= 0 && kind <= 3) {
                if (n == cap) {
                    size_t nc = cap ? cap * 2 : 16;
                    NoteRec *na = realloc(list, nc * sizeof *na);
                    if (!na) break;
                    list = na; cap = nc;
                }
                list[n].va = va; list[n].kind = (uint8_t)kind;
                snprintf(list[n].text, sizeof list[n].text, "%s", t + 1);
                n++;
            }
        }
        if (!e) break;
        line = e + 1;
    }
    free(buf);
    *arr = list; *n_out = n;
    return 1;
}

typedef struct {
    int loaded;
    uint64_t path_hash, dev, ino, size;
    int64_t mtime_sec, mtime_nsec, ctime_sec, ctime_nsec;
    NoteRec *arr;
    size_t n;
} NoteCache;

static NoteCache g_note_cache;

static void notes_cache_drop(void)
{
    free(g_note_cache.arr);
    memset(&g_note_cache, 0, sizeof g_note_cache);
}

static int note_rec_compare(const void *a, const void *b)
{
    const NoteRec *x = a, *y = b;
    if (x->va < y->va) return -1;
    if (x->va > y->va) return 1;
    return (int)x->kind - (int)y->kind;
}

static int notes_cache_key_current(uint64_t ph)
{
    return g_note_cache.loaded
        && g_note_cache.path_hash == ph
        && g_note_cache.dev == G.identity_dev
        && g_note_cache.ino == G.identity_ino
        && g_note_cache.size == G.size
        && g_note_cache.mtime_sec == G.identity_mtime_sec
        && g_note_cache.mtime_nsec == G.identity_mtime_nsec
        && g_note_cache.ctime_sec == G.identity_ctime_sec
        && g_note_cache.ctime_nsec == G.identity_ctime_nsec;
}

static int notes_cache_ensure(void)
{
    if (!G.path_len || G.path_len >= 4096)
        return 0;
    uint64_t ph = graph_path_hash((const uint8_t *)G.path, G.path_len);
    if (notes_cache_key_current(ph))
        return g_note_cache.n > 0;
    notes_cache_drop();
    g_note_cache.path_hash = ph;
    g_note_cache.dev = G.identity_dev;
    g_note_cache.ino = G.identity_ino;
    g_note_cache.size = G.size;
    g_note_cache.mtime_sec = G.identity_mtime_sec;
    g_note_cache.mtime_nsec = G.identity_mtime_nsec;
    g_note_cache.ctime_sec = G.identity_ctime_sec;
    g_note_cache.ctime_nsec = G.identity_ctime_nsec;
    g_note_cache.loaded = 1;
    char path[4096];
    if (!notes_path_mode(path, sizeof path, 0))
        return 0;
    NoteRec *arr = NULL;
    size_t n = 0;
    int stale = 0;
    uint64_t gen = 0;
    notes_load(path, &arr, &n, &stale, &gen);
    (void)stale; (void)gen;
    if (n > 1)
        qsort(arr, n, sizeof *arr, note_rec_compare);
    g_note_cache.arr = arr;
    g_note_cache.n = n;
    return n > 0;
}

static int notes_any_for_image(void)
{
    return notes_cache_ensure();
}

static int note_lookup_va(uint64_t va, uint8_t kind, char *out, size_t cap)
{
    if (!out || cap == 0)
        return 0;
    out[0] = 0;
    if (!notes_cache_ensure() || !g_note_cache.arr)
        return 0;
    size_t lo = 0, hi = g_note_cache.n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (g_note_cache.arr[mid].va < va) lo = mid + 1;
        else hi = mid;
    }
    for (size_t i = lo; i < g_note_cache.n && g_note_cache.arr[i].va == va; ++i) {
        if (g_note_cache.arr[i].kind != kind)
            continue;
        const char *t = g_note_cache.arr[i].text;
        size_t l = strlen(t);
        if (l >= cap) l = cap - 1;
        memcpy(out, t, l);
        out[l] = 0;
        return 1;
    }
    return 0;
}

static int note_c_identifier(const char *in, char *out, size_t cap)
{
    if (!in || !*in || cap < 2)
        return 0;
    size_t n = 0;
    if (!((in[0] >= 'a' && in[0] <= 'z') || (in[0] >= 'A' && in[0] <= 'Z')
          || in[0] == '_'))
        out[n++] = '_';
    for (size_t i = 0; in[i] && n + 1 < cap; ++i) {
        unsigned char c = (unsigned char)in[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
            || (c >= '0' && c <= '9') || c == '_')
            out[n++] = (char)c;
        else
            out[n++] = '_';
    }
    out[n] = 0;
    static const char *const kw[] = {
        "auto","break","case","char","const","continue","default","do","double",
        "else","enum","extern","float","for","goto","if","inline","int","long",
        "register","restrict","return","short","signed","sizeof","static",
        "struct","switch","typedef","union","unsigned","void","volatile","while",
        "_Bool","_Complex","_Imaginary"
    };
    for (size_t i = 0; i < sizeof kw / sizeof kw[0]; ++i)
        if (strcmp(out, kw[i]) == 0) {
            size_t l = strlen(out);
            if (l + 4 < cap) {
                memmove(out + 3, out, l + 1);
                memcpy(out, "fn_", 3);
            } else {
                return 0;
            }
            break;
        }
    return n > 0;
}

static int note_c_name_for_va(uint64_t va, char *out, size_t cap)
{
    char raw[1024];
    if (!note_lookup_va(va, 0, raw, sizeof raw))
        return 0;
    return note_c_identifier(raw, out, cap);
}

static int notes_save(const char *path, const NoteRec *arr, size_t n)
{
    char tmp[4096 + 64];
    snprintf(tmp, sizeof tmp, "%s.tmp.%u", path, (unsigned)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return 0;
    Buf b = {0};
    char hdr[256];
    int hn = snprintf(hdr, sizeof hdr, "#rexid\t%llu\t%llu\t%llu\t%lld\t%lld\t%lld\t%lld\n",
                      (unsigned long long)G.identity_dev, (unsigned long long)G.identity_ino,
                      (unsigned long long)G.size, (long long)G.identity_mtime_sec,
                      (long long)G.identity_mtime_nsec, (long long)G.identity_ctime_sec,
                      (long long)G.identity_ctime_nsec);
    buf_put(&b, (const uint8_t *)hdr, (size_t)hn);
    for (size_t i = 0; i < n; ++i) {
        char line[128];
        int ln = snprintf(line, sizeof line, "%u\t%llx\t", arr[i].kind,
                          (unsigned long long)arr[i].va);
        buf_put(&b, (const uint8_t *)line, (size_t)ln);
        buf_put(&b, (const uint8_t *)arr[i].text, strlen(arr[i].text));
        buf_ch(&b, '\n');
    }
    int ok = !b.failed;
    size_t wr = 0;
    while (ok && wr < b.len) {
        ssize_t w = write(fd, b.data + wr, b.len - wr);
        if (w < 0) { if (errno == EINTR) continue; ok = 0; break; }
        wr += (size_t)w;
    }
    if (ok && fsync(fd) != 0) ok = 0;
    if (close(fd) != 0) ok = 0;
    free(b.data);
    if (!ok) { unlink(tmp); return 0; }
    if (rename(tmp, path) != 0) { unlink(tmp); return 0; }
    return 1;
}

static const char *note_kind_name(int k)
{
    return k == 0 ? "name" : k == 1 ? "comment" : k == 2 ? "type" : "bookmark";
}

static int emit_annotate_query(Buf *out, uint64_t cursor, uint64_t limit,
                               uint64_t va, uint64_t kind, const uint8_t *text, size_t text_len)
{
    char path[4096];
    if (!notes_path(path, sizeof path)) return AN_ERR_IO;
    NoteRec *arr = NULL; size_t n = 0; int stale = 0; uint64_t gen = 0;
    notes_load(path, &arr, &n, &stale, &gen);
    if (limit == 0 || limit > 512) limit = 64;
    if (cursor == 0 && kind >= 4 && text_len == 0) {
        /* internal list sentinel not used */
    }
    if (limit == 512 && kind == 3 && text_len == 0 && va == 0) { /* list query routed separately */ }
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    if (va == 0 && kind == 0 && text_len == 0 && limit != 512) {
        /* list annotations */
        uint64_t total = n;
        uint64_t start = cursor < total ? cursor : total;
        uint64_t end = start + limit;
        if (end > total) end = total;
        buf_bool_field(out, "stale", stale, &f);
        buf_hex_field(out, "generation", gen, &f);
        buf_dec_field(out, "count", total, &f);
        buf_lit(out, ",\"items\":[");
        for (uint64_t i = start; i < end; ++i) {
            if (i > start) buf_ch(out, ',');
            buf_ch(out, '{'); int it = 1;
            buf_dec_field(out, "index", i, &it);
            buf_hex_field(out, "va", arr[i].va, &it);
            buf_key(out, "kind", &it); buf_json_cstr(out, note_kind_name(arr[i].kind), strlen(note_kind_name(arr[i].kind)));
            buf_key(out, "text", &it); buf_json_cstr(out, arr[i].text, strlen(arr[i].text));
            buf_ch(out, '}');
        }
        buf_lit(out, "],\"stop_reason\":");
        buf_json_cstr(out, end < total ? "page_limit" : "end", end < total ? 10 : 3);
        if (end < total) { buf_lit(out, ",\"next_cursor\":"); buf_hex_str(out, end); }
        buf_ch(out, '}');
        free(arr); return AN_OK;
    }
    if (va == 0 && kind == 255 && text_len == 0) return AN_ERR_ARGS;
    /* add/replace */
    int updated = 0;
    size_t use = n;
    for (size_t i = 0; i < n; ++i) {
        if (arr[i].va == va && arr[i].kind == kind) { use = i; updated = 1; break; }
    }
    if (!updated) {
        if (n >= 2048) { free(arr); return AN_ERR_ARGS; }
        NoteRec *na = realloc(arr, (n + 1) * sizeof *na);
        if (!na) { free(arr); return AN_ERR_OOM; }
        arr = na; use = n; n++;
        memset(&arr[use], 0, sizeof arr[use]);
        arr[use].va = va; arr[use].kind = (uint8_t)kind;
    } else {
        NoteRec *na = realloc(arr, (n + 1) * sizeof *na);
        if (na) arr = na;
    }
    size_t tl = text_len < sizeof arr[use].text - 1 ? text_len : sizeof arr[use].text - 1;
    memcpy(arr[use].text, text, tl); arr[use].text[tl] = 0;
    for (size_t i = 0; i < tl; ++i)
        if (arr[use].text[i] == '\n' || arr[use].text[i] == '\t' || arr[use].text[i] == '\r')
            arr[use].text[i] = ' ';
    int saved = notes_save(path, arr, n);
    notes_cache_drop();
    buf_bool_field(out, "saved", saved, &f);
    buf_bool_field(out, "updated", updated, &f);
    buf_hex_field(out, "va", va, &f);
    buf_key(out, "kind", &f); buf_json_cstr(out, note_kind_name((int)kind), strlen(note_kind_name((int)kind)));
    buf_dec_field(out, "count", n, &f);
    buf_hex_field(out, "generation", gen, &f);
    buf_ch(out, '}');
    free(arr);
    return saved ? AN_OK : AN_ERR_IO;
}

static int emit_annotations_list(Buf *out, uint64_t cursor, uint64_t limit)
{
    char path[4096];
    if (!notes_path(path, sizeof path)) return AN_ERR_IO;
    NoteRec *arr = NULL; size_t n = 0; int stale = 0; uint64_t gen = 0;
    notes_load(path, &arr, &n, &stale, &gen);
    if (limit == 0 || limit > 512) limit = 64;
    uint64_t total = n;
    uint64_t start = cursor < total ? cursor : total;
    uint64_t end = start + limit;
    if (end > total) end = total;
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_bool_field(out, "stale", stale, &f);
    buf_hex_field(out, "generation", gen, &f);
    buf_dec_field(out, "count", total, &f);
    buf_lit(out, ",\"items\":[");
    for (uint64_t i = start; i < end; ++i) {
        if (i > start) buf_ch(out, ',');
        buf_ch(out, '{'); int it = 1;
        buf_dec_field(out, "index", i, &it);
        buf_hex_field(out, "va", arr[i].va, &it);
        buf_key(out, "kind", &it); buf_json_cstr(out, note_kind_name(arr[i].kind), strlen(note_kind_name(arr[i].kind)));
        buf_key(out, "text", &it); buf_json_cstr(out, arr[i].text, strlen(arr[i].text));
        buf_ch(out, '}');
    }
    buf_lit(out, "],\"stop_reason\":");
    buf_json_cstr(out, end < total ? "page_limit" : "end", end < total ? 10 : 3);
    if (end < total) { buf_lit(out, ",\"next_cursor\":"); buf_hex_str(out, end); }
    buf_ch(out, '}');
    free(arr);
    return AN_OK;
}

static int emit_unannotate_query(Buf *out, uint64_t va, uint64_t kind)
{
    char path[4096];
    if (!notes_path(path, sizeof path)) return AN_ERR_IO;
    NoteRec *arr = NULL; size_t n = 0; int stale = 0; uint64_t gen = 0;
    notes_load(path, &arr, &n, &stale, &gen);
    size_t w = 0, removed = 0;
    for (size_t i = 0; i < n; ++i) {
        if (arr[i].va == va && (kind > 3 || arr[i].kind == kind)) { removed++; continue; }
        if (w != i) arr[w] = arr[i];
        w++;
    }
    int saved = removed ? notes_save(path, arr, w) : 1;
    if (removed) notes_cache_drop();
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_bool_field(out, "saved", saved, &f);
    buf_bool_field(out, "stale", stale, &f);
    buf_dec_field(out, "removed", removed, &f);
    buf_dec_field(out, "count", w, &f);
    buf_hex_field(out, "va", va, &f);
    buf_hex_field(out, "generation", gen, &f);
    buf_ch(out, '}');
    free(arr);
    return saved ? AN_OK : AN_ERR_IO;
}

static int emit_cache_gc_query(Buf *out, const uint8_t *dirp, size_t dirp_len, uint64_t max_age)
{
    char dir[4096];
    if (dirp && dirp_len && dirp_len < sizeof dir) {
        memcpy(dir, dirp, dirp_len); dir[dirp_len] = 0;
    } else {
        graph_cache_dir(dir, sizeof dir);
    }
    if (max_age == 0) max_age = 30ull * 86400ull;
    if (max_age > 3650ull * 86400ull) max_age = 3650ull * 86400ull;
    DIR *d = opendir(dir);
    uint64_t scanned = 0, removed = 0, bytes = 0;
    int truncated = 0;
    time_t now = time(NULL);
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (scanned >= 4096) { truncated = 1; break; }
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            int managed = strncmp(de->d_name, "index-", 6) == 0
                || strncmp(de->d_name, "funcs-", 6) == 0
                || strncmp(de->d_name, "notes-", 6) == 0
                || strstr(de->d_name, ".tmp") != NULL;
            if (!managed) continue;
            scanned++;
            char full[4096];
            snprintf(full, sizeof full, "%s/%s", dir, de->d_name);
            struct stat st;
            if (lstat(full, &st) != 0 || !S_ISREG(st.st_mode)) continue;
            int is_tmp = strstr(de->d_name, ".tmp") != NULL;
            if (is_tmp || (now >= st.st_mtime && (uint64_t)(now - st.st_mtime) > max_age)) {
                if (unlink(full) == 0) { removed++; bytes += (uint64_t)st.st_size; }
            }
        }
        closedir(d);
    }
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "dir", &f); buf_json_cstr(out, dir, strlen(dir));
    buf_dec_field(out, "max_age_sec", max_age, &f);
    buf_dec_field(out, "scanned", scanned, &f);
    buf_dec_field(out, "removed", removed, &f);
    buf_dec_field(out, "reclaimed_bytes", bytes, &f);
    buf_bool_field(out, "truncated", truncated, &f);
    buf_ch(out, '}');
    return d ? AN_OK : AN_OK;
}
