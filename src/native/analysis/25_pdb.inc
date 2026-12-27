/* Standalone PDB 7.0 (MSF) reader: stream directory, PDB info, DBI modules,
   optional debug header section table, CodeView symbol records and TPI
   aggregate type records. Read-only, bounded, streamed from the mmap. */

#define PDB_MAX_DIR_BYTES (64u << 20)
#define PDB_MAX_STREAMS 65536u
#define PDB_MAX_RECORDS 2000000u

typedef struct {
    uint32_t size;
    uint32_t blocks_off;
    uint32_t nblocks;
    int nil;
} PdbStream;

typedef struct {
    const uint8_t *map;
    size_t sz;
    uint32_t block_size, fpm_block, num_blocks, num_directory_bytes;
    uint32_t unknown1, block_map_addr;
    uint8_t *dir;
    size_t dir_len;
    PdbStream *streams;
    uint32_t nstreams;
} PdbFile;

typedef struct {
    const PdbFile *p;
    uint32_t stream;
    uint64_t size;
    uint64_t pos;
    uint8_t buf[4096];
    uint64_t buf_start;
    size_t buf_len;
    int failed;
} PdbRd;

typedef struct {
    uint32_t virtual_size, virtual_address, raw_size, raw_offset;
    uint32_t characteristics;
    char name[9];
} PdbSec;

static const char PDB7_MAGIC[32] = "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS";

static int pdb_block_size_ok(uint32_t bs)
{
    return bs == 512 || bs == 1024 || bs == 2048 || bs == 4096
        || bs == 8192 || bs == 16384 || bs == 32768;
}

static int pdb_msf_open(const uint8_t *map, size_t sz, PdbFile *p)
{
    memset(p, 0, sizeof *p);
    p->map = map;
    p->sz = sz;
    if (!map || sz < 56 || memcmp(map, PDB7_MAGIC, 32) != 0)
        return 0;
    uint32_t bs = rex_rd32(map + 32);
    uint32_t fpm = rex_rd32(map + 36);
    uint32_t nb = rex_rd32(map + 40);
    uint32_t dirbytes = rex_rd32(map + 44);
    uint32_t unk = rex_rd32(map + 48);
    uint32_t bmap = rex_rd32(map + 52);
    if (!pdb_block_size_ok(bs) || !nb || nb > (uint32_t)(sz / bs)
        || dirbytes < 4 || dirbytes > PDB_MAX_DIR_BYTES || bmap >= nb)
        return 0;
    if ((uint64_t)nb * bs > sz) return 0;
    p->block_size = bs;
    p->fpm_block = fpm;
    p->num_blocks = nb;
    p->num_directory_bytes = dirbytes;
    p->unknown1 = unk;
    p->block_map_addr = bmap;
    uint32_t ndirblocks = (dirbytes + bs - 1) / bs;
    if ((uint64_t)ndirblocks * 4 > bs) return 0;
    const uint8_t *bm = map + (uint64_t)bmap * bs;
    uint8_t *dir = malloc(dirbytes);
    if (!dir) return 0;
    size_t copied = 0;
    for (uint32_t i = 0; i < ndirblocks; ++i) {
        uint32_t blk = rex_rd32(bm + i * 4);
        if (blk >= nb) { free(dir); return 0; }
        size_t take = dirbytes - copied;
        if (take > bs) take = bs;
        uint64_t foff = (uint64_t)blk * bs;
        if (foff + take > sz) { free(dir); return 0; }
        memcpy(dir + copied, map + foff, take);
        copied += take;
    }
    p->dir = dir;
    p->dir_len = dirbytes;
    uint32_t nstreams = rex_rd32(dir);
    if (nstreams > PDB_MAX_STREAMS || 4 + (uint64_t)nstreams * 4 > dirbytes) {
        free(dir); p->dir = NULL; return 0;
    }
    PdbStream *st = calloc(nstreams ? nstreams : 1, sizeof *st);
    if (!st) { free(dir); p->dir = NULL; return 0; }
    size_t cur = 4 + (size_t)nstreams * 4;
    for (uint32_t i = 0; i < nstreams; ++i) {
        uint32_t ssize = rex_rd32(dir + 4 + (size_t)i * 4);
        st[i].size = ssize;
        if (ssize == 0xffffffffu) {
            st[i].nil = 1;
            st[i].nblocks = 0;
            st[i].blocks_off = (uint32_t)cur;
            continue;
        }
        uint32_t nblk = (uint32_t)(((uint64_t)ssize + bs - 1) / bs);
        if ((uint64_t)cur + (uint64_t)nblk * 4 > dirbytes) {
            free(st); free(dir); p->dir = NULL; return 0;
        }
        st[i].nblocks = nblk;
        st[i].blocks_off = (uint32_t)cur;
        cur += (size_t)nblk * 4;
    }
    p->streams = st;
    p->nstreams = nstreams;
    return 1;
}

static void pdb_msf_close(PdbFile *p)
{
    if (!p) return;
    free(p->dir);
    free(p->streams);
    memset(p, 0, sizeof *p);
}

static int pdb_stream_read(const PdbFile *p, uint32_t stream, uint64_t off,
                           uint8_t *dst, size_t len)
{
    if (!p || stream >= p->nstreams) return 0;
    const PdbStream *s = &p->streams[stream];
    if (s->nil) return len == 0;
    if (off > s->size || len > s->size - off) return 0;
    while (len) {
        uint64_t bi = off / p->block_size;
        uint32_t bo = (uint32_t)(off % p->block_size);
        if (bi >= s->nblocks) return 0;
        uint32_t blk = rex_rd32(p->dir + s->blocks_off + bi * 4);
        if (blk >= p->num_blocks) return 0;
        size_t take = p->block_size - bo;
        if (take > len) take = len;
        uint64_t foff = (uint64_t)blk * p->block_size + bo;
        if (foff + take > p->sz) return 0;
        memcpy(dst, p->map + foff, take);
        dst += take;
        off += take;
        len -= take;
    }
    return 1;
}

static int pdb_rd_init(PdbRd *r, const PdbFile *p, uint32_t stream)
{
    memset(r, 0, sizeof *r);
    r->p = p;
    r->stream = stream;
    if (!p || stream >= p->nstreams) { r->failed = 1; return 0; }
    if (p->streams[stream].nil) { r->size = 0; return 1; }
    r->size = p->streams[stream].size;
    return 1;
}

static int pdb_rd_ensure(PdbRd *r, size_t *avail)
{
    if (r->failed) { *avail = 0; return 0; }
    if (r->pos >= r->size) { *avail = 0; return 0; }
    if (r->buf_len && r->pos >= r->buf_start
        && r->pos < r->buf_start + r->buf_len) {
        *avail = (size_t)(r->buf_start + r->buf_len - r->pos);
        return 1;
    }
    size_t want = r->size - r->pos > sizeof r->buf
                ? sizeof r->buf : (size_t)(r->size - r->pos);
    if (!pdb_stream_read(r->p, r->stream, r->pos, r->buf, want)) {
        r->failed = 1;
        *avail = 0;
        return 0;
    }
    r->buf_start = r->pos;
    r->buf_len = want;
    *avail = want;
    return 1;
}

static int pdb_rd_read(PdbRd *r, uint8_t *dst, size_t n)
{
    while (n) {
        size_t avail = 0;
        if (!pdb_rd_ensure(r, &avail) || !avail) {
            r->failed = 1;
            return 0;
        }
        const uint8_t *src = r->buf + (size_t)(r->pos - r->buf_start);
        size_t take = avail < n ? avail : n;
        if (dst) { memcpy(dst, src, take); dst += take; }
        r->pos += take;
        n -= take;
    }
    return 1;
}

static int pdb_rd_skip(PdbRd *r, uint64_t n)
{
    if (r->failed || n > r->size - r->pos) {
        r->failed = 1;
        return 0;
    }
    r->pos += n;
    return 1;
}

static int pdb_rd_seek(PdbRd *r, uint64_t off)
{
    if (r->failed || off > r->size) {
        r->failed = 1;
        return 0;
    }
    r->pos = off;
    return 1;
}

static int pdb_rd_u8(PdbRd *r, uint8_t *v)
{
    return pdb_rd_read(r, v, 1);
}

static int pdb_rd_u16(PdbRd *r, uint16_t *v)
{
    uint8_t b[2];
    if (!pdb_rd_read(r, b, 2)) return 0;
    *v = rex_rd16(b);
    return 1;
}

static int pdb_rd_u32(PdbRd *r, uint32_t *v)
{
    uint8_t b[4];
    if (!pdb_rd_read(r, b, 4)) return 0;
    *v = rex_rd32(b);
    return 1;
}

static int pdb_rd_cstr(PdbRd *r, char *out, size_t cap, int *truncated)
{
    size_t n = 0;
    if (truncated) *truncated = 0;
    if (!cap) return 0;
    while (r->pos < r->size) {
        size_t avail = 0;
        if (!pdb_rd_ensure(r, &avail) || !avail) return 0;
        const uint8_t *src = r->buf + (size_t)(r->pos - r->buf_start);
        size_t i = 0;
        while (i < avail && src[i]) i++;
        if (i) {
            size_t cp = i;
            if (n + cp > cap - 1) {
                cp = cap - 1 - n;
                if (truncated) *truncated = 1;
            }
            if (cp && out) memcpy(out + n, src, cp);
            n += cp;
            r->pos += i;
        }
        if (i < avail && src[i] == 0) {
            r->pos++;
            out[n] = 0;
            return 1;
        }
    }
    if (out) out[n < cap ? n : cap - 1] = 0;
    r->failed = 1;
    return 0;
}

/* ------------------------------------------------------------ PDB sections */

static int pdb_parse_sections(const PdbFile *p, uint32_t stream, PdbSec *secs,
                              size_t max_secs, size_t *nsec_out)
{
    *nsec_out = 0;
    if (!p || stream >= p->nstreams) return 0;
    const PdbStream *s = &p->streams[stream];
    if (s->nil) return 0;
    uint64_t n = s->size / 40;
    if (n > max_secs) n = max_secs;
    PdbRd r;
    if (!pdb_rd_init(&r, p, stream)) return 0;
    for (uint64_t i = 0; i < n; ++i) {
        uint8_t h[40];
        if (!pdb_rd_read(&r, h, 40)) break;
        PdbSec *sc = &secs[i];
        size_t nl = 0;
        while (nl < 8 && h[nl]) nl++;
        memcpy(sc->name, h, nl);
        sc->name[nl] = 0;
        sc->virtual_size = rex_rd32(h + 8);
        sc->virtual_address = rex_rd32(h + 12);
        sc->raw_size = rex_rd32(h + 16);
        sc->raw_offset = rex_rd32(h + 20);
        sc->characteristics = rex_rd32(h + 36);
        (*nsec_out)++;
    }
    return 1;
}

static int pdb_rva_for(const PdbSec *secs, size_t nsecs, uint16_t segment,
                       uint32_t off, uint64_t *rva)
{
    if (!segment || segment > nsecs) return 0;
    const PdbSec *s = &secs[segment - 1];
    *rva = (uint64_t)s->virtual_address + off;
    return 1;
}

static const char *pdb_public_flag_name(uint32_t f)
{
    switch (f & 3u) {
    case 1: return "code";
    case 2: return "function";
    case 3: return "code_function";
    default: return "none";
    }
}

static void pdb_emit_sec_flags(Buf *out, uint32_t fl, int *f)
{
    char perms[4];
    perms[0] = (fl & 0x40000000u) ? 'r' : '-';
    perms[1] = (fl & 0x80000000u) ? 'w' : '-';
    perms[2] = (fl & 0x20000000u) ? 'x' : '-';
    perms[3] = 0;
    buf_key(out, "permissions", f);
    buf_json_cstr(out, perms, 3);
    buf_hex_field(out, "characteristics", fl, f);
}

static void pdb_emit_info(Buf *out, const PdbFile *p, int *f)
{
    buf_key(out, "pdb_info", f);
    if (p->nstreams <= 1) { buf_lit(out, "null"); return; }
    uint8_t h[28];
    if (!pdb_stream_read(p, 1, 0, h, 28)) { buf_lit(out, "null"); return; }
    char guid[40];
    clr_guid_str(h + 12, guid);
    buf_ch(out, '{');
    int xf = 1;
    buf_hex_field(out, "version", rex_rd32(h), &xf);
    buf_hex_field(out, "signature", rex_rd32(h + 4), &xf);
    buf_dec_field(out, "age", rex_rd32(h + 8), &xf);
    buf_str_field(out, "guid", (const uint8_t *)guid, 36, &xf);
    buf_ch(out, '}');
}

static void pdb_emit_modules(Buf *out, const PdbFile *p, uint64_t modi_size,
                             uint64_t modi_off, int *f)
{
    buf_key(out, "module_items", f);
    buf_ch(out, '[');
    uint64_t total = 0, emitted = 0, consumed = 0;
    int trunc = 0, more = 0, first = 1;
    PdbRd r;
    if (pdb_rd_init(&r, p, 3) && pdb_rd_seek(&r, modi_off)) {
        while (consumed + 64 <= modi_size) {
            uint8_t h[64];
            if (!pdb_rd_read(&r, h, 64)) { trunc = 1; break; }
            consumed += 64;
            if (total >= 65536) { more = 1; break; }
            total++;
            char name[512], obj[512];
            int t1 = 0, t2 = 0;
            if (!pdb_rd_cstr(&r, name, sizeof name, &t1)
                || !pdb_rd_cstr(&r, obj, sizeof obj, &t2)) {
                trunc = 1;
                break;
            }
            consumed = r.pos - modi_off;
            if (t1 || t2) trunc = 1;
            if (consumed + 64 <= modi_size) {
                uint64_t pad = (4 - (consumed & 3)) & 3;
                if (pad && consumed + pad + 64 <= modi_size) {
                    if (!pdb_rd_skip(&r, pad)) { trunc = 1; break; }
                    consumed += pad;
                }
            }
            if (emitted >= 512) continue;
            if (!first) buf_ch(out, ',');
            first = 0;
            emitted++;
            buf_ch(out, '{');
            int mf = 1;
            buf_dec_field(out, "index", total - 1, &mf);
            buf_str_field(out, "name", (const uint8_t *)name, strlen(name), &mf);
            buf_str_field(out, "obj_file", (const uint8_t *)obj, strlen(obj), &mf);
            uint16_t flags = rex_rd16(h + 32);
            uint16_t stream = rex_rd16(h + 34);
            uint16_t numfiles = rex_rd16(h + 48);
            buf_dec_field(out, "stream_index", stream, &mf);
            buf_hex_field(out, "flags", flags, &mf);
            buf_bool_field(out, "ec_enabled", (flags & 0x2u) != 0, &mf);
            buf_dec_field(out, "type_server_index", flags >> 8, &mf);
            buf_hex_field(out, "sym_bytes", rex_rd32(h + 36), &mf);
            buf_hex_field(out, "c11_bytes", rex_rd32(h + 40), &mf);
            buf_hex_field(out, "c13_bytes", rex_rd32(h + 44), &mf);
            buf_dec_field(out, "source_files", numfiles, &mf);
            buf_key(out, "name_truncated", &mf);
            buf_lit(out, t1 ? "true" : "false");
            buf_ch(out, '}');
        }
    } else {
        trunc = 1;
    }
    buf_ch(out, ']');
    buf_dec_field(out, "modules_total", total, f);
    buf_dec_field(out, "modules_emitted", emitted, f);
    buf_bool_field(out, "modules_truncated", more || trunc, f);
}

static void pdb_emit_sections(Buf *out, const PdbSec *secs, size_t nsecs, int *f)
{
    buf_key(out, "section_items", f);
    buf_ch(out, '[');
    for (size_t i = 0; i < nsecs; ++i) {
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int sf = 1;
        buf_dec_field(out, "index", i, &sf);
        buf_str_field(out, "name", (const uint8_t *)secs[i].name,
                      strlen(secs[i].name), &sf);
        buf_hex_field(out, "virtual_address", secs[i].virtual_address, &sf);
        buf_hex_field(out, "virtual_size", secs[i].virtual_size, &sf);
        buf_hex_field(out, "raw_offset", secs[i].raw_offset, &sf);
        buf_hex_field(out, "raw_size", secs[i].raw_size, &sf);
        pdb_emit_sec_flags(out, secs[i].characteristics, &sf);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_dec_field(out, "sections_total", nsecs, f);
}

static int pdb_emit_symbols(Buf *out, const PdbFile *p, uint32_t sym_stream,
                            const PdbSec *secs, size_t nsecs,
                            uint64_t cursor, uint64_t limit,
                            const uint8_t *filter, size_t filter_len, int *f)
{
    buf_key(out, "symbol_items", f);
    buf_ch(out, '[');
    uint64_t supported = 0, matched = 0, emitted = 0, next = 0;
    uint64_t records = 0;
    int more = 0, scan_trunc = 0, parse_err = 0, first = 1;
    PdbRd r;
    if (!pdb_rd_init(&r, p, sym_stream)) {
        parse_err = 1;
    } else {
        uint64_t rec_cap = 65536;
        uint8_t *rec = malloc(rec_cap);
        if (!rec) {
            parse_err = 1;
        } else {
            while (r.pos + 4 <= r.size) {
                if (records >= PDB_MAX_RECORDS) { scan_trunc = 1; break; }
                uint16_t rlen = 0, kind = 0;
                if (!pdb_rd_u16(&r, &rlen) || !pdb_rd_u16(&r, &kind)) {
                    parse_err = 1;
                    break;
                }
                if (rlen < 2) { parse_err = 1; break; }
                size_t payload_len = rlen - 2;
                if (payload_len > r.size - r.pos) { parse_err = 1; break; }
                if (payload_len > rec_cap) {
                    if (!pdb_rd_skip(&r, payload_len)) { parse_err = 1; break; }
                    records++;
                    continue;
                }
                if (!pdb_rd_read(&r, rec, payload_len)) { parse_err = 1; break; }
                records++;
                const uint8_t *nm = NULL;
                size_t nml = 0;
                const char *kname = NULL;
                uint32_t pflags = 0, type_index = 0, data_off = 0;
                uint16_t seg = 0, module = 0;
                uint32_t sym_off = 0;
                int is_sym = 1;
                switch (kind) {
                case 0x110e: /* S_PUB32 */
                    if (payload_len < 10) { is_sym = 0; break; }
                    pflags = rex_rd32(rec);
                    data_off = rex_rd32(rec + 4);
                    seg = rex_rd16(rec + 8);
                    nm = rec + 10; nml = payload_len - 10;
                    kname = "public";
                    break;
                case 0x110d: /* S_GDATA32 */
                case 0x110c: /* S_LDATA32 */
                case 0x1112: /* S_GTHREAD32 */
                case 0x1111: /* S_LTHREAD32 */
                    if (payload_len < 10) { is_sym = 0; break; }
                    type_index = rex_rd32(rec);
                    data_off = rex_rd32(rec + 4);
                    seg = rex_rd16(rec + 8);
                    nm = rec + 10; nml = payload_len - 10;
                    kname = kind == 0x110c ? "local_data"
                          : kind == 0x1112 || kind == 0x1111 ? "thread_data"
                          : "global_data";
                    break;
                case 0x1125: /* S_PROCREF */
                case 0x1127: /* S_LPROCREF */
                    if (payload_len < 10) { is_sym = 0; break; }
                    sym_off = rex_rd32(rec + 4);
                    module = rex_rd16(rec + 8);
                    nm = rec + 10; nml = payload_len - 10;
                    kname = kind == 0x1125 ? "proc_ref" : "local_proc_ref";
                    break;
                case 0x1108: /* S_UDT */
                    if (payload_len < 4) { is_sym = 0; break; }
                    type_index = rex_rd32(rec);
                    nm = rec + 4; nml = payload_len - 4;
                    kname = "udt";
                    break;
                default:
                    is_sym = 0;
                    break;
                }
                if (!is_sym) continue;
                size_t nl = 0;
                while (nl < nml && nm[nl]) nl++;
                if (nl == 0 || nl >= nml) continue;
                supported++;
                if (filter_len && !clr_compare_substr(nm, nl, filter, filter_len))
                    continue;
                uint64_t mi = matched++;
                if (mi < cursor) continue;
                if (emitted >= limit) {
                    if (!more) next = mi;
                    more = 1;
                    continue;
                }
                if (!first) buf_ch(out, ',');
                first = 0;
                emitted++;
                buf_ch(out, '{');
                int sf = 1;
                buf_dec_field(out, "index", mi, &sf);
                buf_str_field(out, "name", nm, nl, &sf);
                buf_key(out, "kind", &sf);
                buf_json_cstr(out, kname, strlen(kname));
                buf_hex_field(out, "record_kind", kind, &sf);
                buf_hex_field(out, "record_offset", records - 1, &sf);
                if (kind == 0x110e) {
                    buf_hex_field(out, "flags", pflags, &sf);
                    buf_key(out, "flag_name", &sf);
                    const char *pfn = pdb_public_flag_name(pflags);
                    buf_json_cstr(out, pfn, strlen(pfn));
                    buf_bool_field(out, "code", (pflags & 1u) != 0, &sf);
                    buf_bool_field(out, "function", (pflags & 2u) != 0, &sf);
                    buf_bool_field(out, "managed", (pflags & 4u) != 0, &sf);
                    buf_bool_field(out, "msil", (pflags & 8u) != 0, &sf);
                }
                if (type_index) buf_hex_field(out, "type_index", type_index, &sf);
                if (kind == 0x1125 || kind == 0x1127) {
                    buf_hex_field(out, "sym_offset", sym_off, &sf);
                    buf_dec_field(out, "module", module, &sf);
                } else {
                    buf_dec_field(out, "segment", seg, &sf);
                    buf_hex_field(out, "offset", data_off, &sf);
                    uint64_t rva = 0;
                    if (pdb_rva_for(secs, nsecs, seg, data_off, &rva))
                        buf_hex_field(out, "rva", rva, &sf);
                }
                buf_ch(out, '}');
            }
            free(rec);
        }
    }
    buf_ch(out, ']');
    buf_dec_field(out, "symbols_offset", cursor, f);
    buf_dec_field(out, "symbols_emitted", emitted, f);
    buf_dec_field(out, "symbols_total", supported, f);
    buf_dec_field(out, "symbols_matched", matched, f);
    buf_dec_field(out, "symbol_records_total", records, f);
    buf_bool_field(out, "symbols_truncated", more, f);
    if (more) buf_dec_field(out, "next_cursor", next, f);
    if (scan_trunc) buf_bool_field(out, "symbols_scan_truncated", 1, f);
    if (parse_err) buf_bool_field(out, "symbols_parse_error", 1, f);
    return more;
}

static int pdb_cv_numeric(const uint8_t *p, size_t n, size_t *pos, uint64_t *out)
{
    if (*pos + 2 > n) return 0;
    uint16_t leaf = rex_rd16(p + *pos);
    *pos += 2;
    if (leaf < 0x8000u) { *out = leaf; return 1; }
    switch (leaf) {
    case 0x8000: if (*pos + 1 > n) return 0; *out = (uint64_t)(int64_t)(int8_t)p[(*pos)++]; return 1;
    case 0x8001: if (*pos + 2 > n) return 0; *out = (uint64_t)(int64_t)(int16_t)rex_rd16(p + *pos); *pos += 2; return 1;
    case 0x8002: if (*pos + 2 > n) return 0; *out = rex_rd16(p + *pos); *pos += 2; return 1;
    case 0x8003: if (*pos + 4 > n) return 0; *out = (uint64_t)(int64_t)(int32_t)rex_rd32(p + *pos); *pos += 4; return 1;
    case 0x8004: if (*pos + 4 > n) return 0; *out = rex_rd32(p + *pos); *pos += 4; return 1;
    case 0x8009: case 0x800a:
        if (*pos + 8 > n) return 0;
        *out = rex_rd64(p + *pos);
        *pos += 8;
        return 1;
    default:
        return 0;
    }
}

#define PDB_TYPE_EMIT_MAX 256u
#define PDB_FIELD_EMIT_MAX 32u
#define PDB_FIELDLIST_STORE_MAX 16384u

typedef struct {
    uint32_t rel;
    uint64_t off;
    uint32_t len;
} PdbFieldListRec;

typedef struct {
    uint32_t type_index;
    uint64_t record_index;
    uint16_t kind;
    uint16_t members;
    uint16_t properties;
    uint32_t field_list;
    uint32_t underlying_type;
    uint64_t size;
    char *name;
    size_t name_len;
} PdbTypeOut;

static const char *pdb_type_kind_name(uint16_t k)
{
    switch (k) {
    case 0x1504: return "class";
    case 0x1505: return "struct";
    case 0x1506: return "union";
    case 0x1507: return "enum";
    case 0x1519: return "interface";
    default: return NULL;
    }
}

static const char *pdb_access_name(uint16_t attrs)
{
    switch (attrs & 3u) {
    case 1: return "private";
    case 2: return "protected";
    case 3: return "public";
    default: return "none";
    }
}

static const char *pdb_simple_base_name(uint32_t k)
{
    switch (k) {
    case 0x0003: return "void";
    case 0x0008: return "HRESULT";
    case 0x0010: return "signed char";
    case 0x0020: return "unsigned char";
    case 0x0070: return "char";
    case 0x0071: return "wchar_t";
    case 0x007a: return "char16_t";
    case 0x007b: return "char32_t";
    case 0x007c: return "char8_t";
    case 0x0068: return "int8_t";
    case 0x0069: return "uint8_t";
    case 0x0011: case 0x0072: return "short";
    case 0x0021: case 0x0073: return "unsigned short";
    case 0x0012: return "long";
    case 0x0022: return "unsigned long";
    case 0x0013: case 0x0076: return "__int64";
    case 0x0023: case 0x0077: return "unsigned __int64";
    case 0x0014: case 0x0078: return "__int128";
    case 0x0024: case 0x0079: return "unsigned __int128";
    case 0x0074: return "int";
    case 0x0075: return "unsigned int";
    case 0x0040: case 0x0045: return "float";
    case 0x0041: return "double";
    case 0x0042: return "long double";
    case 0x0043: return "__float128";
    case 0x0044: return "_Float48";
    case 0x0046: return "_Float16";
    case 0x0030: case 0x0031: case 0x0032:
    case 0x0033: case 0x0034: return "bool";
    default: return NULL;
    }
}

static size_t pdb_type_label(const PdbTypeOut *tos, size_t nto, uint32_t ti,
                             char *dst, size_t cap)
{
    if (!dst || cap < 2) return 0;
    dst[0] = 0;
    if (!ti) return 0;
    size_t l = 0;
    if (ti < 0x1000u) {
        const char *bn = pdb_simple_base_name(ti & 0xffu);
        if (!bn) return 0;
        l = strlen(bn);
        if (l >= cap) l = cap - 1;
        memcpy(dst, bn, l);
        dst[l] = 0;
        if (((ti >> 8) & 7u) != 0) {
            if (l + 2 < cap) { dst[l++] = ' '; dst[l++] = '*'; dst[l] = 0; }
        }
        return l;
    }
    for (size_t i = 0; i < nto; ++i) {
        if (tos[i].type_index != ti) continue;
        const char *kn = pdb_type_kind_name(tos[i].kind);
        if (!kn) return 0;
        size_t kl = strlen(kn);
        l = kl < cap - 1 ? kl : cap - 1;
        memcpy(dst, kn, l);
        if (l + 1 < cap) dst[l++] = ' ';
        size_t take = tos[i].name_len;
        if (take > cap - 1 - l) take = cap - 1 - l;
        memcpy(dst + l, tos[i].name, take);
        l += take;
        dst[l] = 0;
        return l;
    }
    return 0;
}

static const PdbFieldListRec *pdb_fieldlist_find(const PdbFieldListRec *fls,
                                                 size_t nfls, uint32_t rel)
{
    size_t lo = 0, hi = nfls;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (fls[mid].rel < rel) lo = mid + 1;
        else hi = mid;
    }
    if (lo < nfls && fls[lo].rel == rel) return &fls[lo];
    return NULL;
}

static void pdb_emit_type_fields(Buf *out, const PdbFile *p, uint32_t tpi_stream,
                                 const PdbTypeOut *t, const PdbTypeOut *tos,
                                 size_t nto, const PdbFieldListRec *fls,
                                 size_t nfls, uint32_t idx_begin,
                                 uint8_t *fbuf, int *tf)
{
    buf_key(out, "field_items", tf);
    buf_ch(out, '[');
    int first = 1, trunc = 0, incomplete = 0;
    uint64_t total = 0, emitted = 0;
    uint32_t flti = t->field_list;
    if (flti >= idx_begin) {
        uint32_t rel = flti - idx_begin;
        const PdbFieldListRec *fl = pdb_fieldlist_find(fls, nfls, rel);
        if (fl && fl->len >= 2 && fl->len <= 65536
            && pdb_stream_read(p, tpi_stream, fl->off, fbuf, fl->len)) {
            uint32_t flen = fl->len;
            size_t pos = 0;
            while (pos <= flen) {
                pos = (pos + 3u) & ~(size_t)3u;
                if (pos + 2 > flen) break;
                uint16_t leaf = rex_rd16(fbuf + pos);
                const uint8_t *nm = NULL;
                size_t nl = 0;
                const char *fkind = NULL;
                int has_type = 0, has_offset = 0, has_value = 0, value_signed = 0;
                int has_group = 0;
                uint32_t ftype = 0, overloads = 0, mlist = 0;
                uint64_t foff = 0, fval = 0;
                uint16_t fattr = 0;
                size_t next = 0;
                if (leaf == 0x150d) { /* LF_MEMBER */
                    if (pos + 8 > flen) { incomplete = 1; break; }
                    fattr = rex_rd16(fbuf + pos + 2);
                    ftype = rex_rd32(fbuf + pos + 4);
                    size_t q = pos + 8;
                    if (!pdb_cv_numeric(fbuf, flen, &q, &foff)) { incomplete = 1; break; }
                    if (q >= flen) { incomplete = 1; break; }
                    const uint8_t *z = memchr(fbuf + q, 0, flen - q);
                    if (!z) { incomplete = 1; break; }
                    nm = fbuf + q;
                    nl = (size_t)(z - nm);
                    next = ((size_t)(z - fbuf) + 1u + 3u) & ~(size_t)3u;
                    if (next > flen) next = flen;
                    fkind = "member";
                    has_type = 1;
                    has_offset = 1;
                } else if (leaf == 0x150e) { /* LF_STMEMBER */
                    if (pos + 8 > flen) { incomplete = 1; break; }
                    fattr = rex_rd16(fbuf + pos + 2);
                    ftype = rex_rd32(fbuf + pos + 4);
                    size_t q = pos + 8;
                    if (q >= flen) { incomplete = 1; break; }
                    const uint8_t *z = memchr(fbuf + q, 0, flen - q);
                    if (!z) { incomplete = 1; break; }
                    nm = fbuf + q;
                    nl = (size_t)(z - nm);
                    next = ((size_t)(z - fbuf) + 1u + 3u) & ~(size_t)3u;
                    if (next > flen) next = flen;
                    fkind = "static_member";
                    has_type = 1;
                } else if (leaf == 0x1502) { /* LF_ENUMERATE */
                    if (pos + 4 > flen) { incomplete = 1; break; }
                    fattr = rex_rd16(fbuf + pos + 2);
                    size_t q = pos + 4;
                    uint16_t nleaf = (q + 2 <= flen) ? rex_rd16(fbuf + q) : 0;
                    if (!pdb_cv_numeric(fbuf, flen, &q, &fval)) { incomplete = 1; break; }
                    value_signed = nleaf == 0x8000 || nleaf == 0x8001
                                || nleaf == 0x8003 || nleaf == 0x8009;
                    if (q >= flen) { incomplete = 1; break; }
                    const uint8_t *z = memchr(fbuf + q, 0, flen - q);
                    if (!z) { incomplete = 1; break; }
                    nm = fbuf + q;
                    nl = (size_t)(z - nm);
                    next = ((size_t)(z - fbuf) + 1u + 3u) & ~(size_t)3u;
                    if (next > flen) next = flen;
                    fkind = "enumerator";
                    has_value = 1;
                } else if (leaf == 0x1511) { /* LF_ONEMETHOD */
                    if (pos + 8 > flen) { incomplete = 1; break; }
                    fattr = rex_rd16(fbuf + pos + 2);
                    ftype = rex_rd32(fbuf + pos + 4);
                    size_t q = pos + 8;
                    if (((fattr >> 2) & 7u) >= 4u) {
                        if (q + 4 > flen) { incomplete = 1; break; }
                        q += 4;
                    }
                    if (q >= flen) { incomplete = 1; break; }
                    const uint8_t *z = memchr(fbuf + q, 0, flen - q);
                    if (!z) { incomplete = 1; break; }
                    nm = fbuf + q;
                    nl = (size_t)(z - nm);
                    next = ((size_t)(z - fbuf) + 1u + 3u) & ~(size_t)3u;
                    if (next > flen) next = flen;
                    fkind = "method";
                    has_type = 1;
                } else if (leaf == 0x150f) { /* LF_METHOD */
                    if (pos + 8 > flen) { incomplete = 1; break; }
                    overloads = rex_rd16(fbuf + pos + 2);
                    mlist = rex_rd32(fbuf + pos + 4);
                    size_t q = pos + 8;
                    if (q >= flen) { incomplete = 1; break; }
                    const uint8_t *z = memchr(fbuf + q, 0, flen - q);
                    if (!z) { incomplete = 1; break; }
                    nm = fbuf + q;
                    nl = (size_t)(z - nm);
                    next = ((size_t)(z - fbuf) + 1u + 3u) & ~(size_t)3u;
                    if (next > flen) next = flen;
                    fkind = "method_group";
                    has_group = 1;
                } else if (leaf == 0x1400 || leaf == 0x151a) { /* LF_BCLASS / LF_BINTERFACE */
                    if (pos + 8 > flen) { incomplete = 1; break; }
                    fattr = rex_rd16(fbuf + pos + 2);
                    ftype = rex_rd32(fbuf + pos + 4);
                    size_t q = pos + 8;
                    if (!pdb_cv_numeric(fbuf, flen, &q, &foff)) { incomplete = 1; break; }
                    next = (q + 3u) & ~(size_t)3u;
                    if (next > flen) next = flen;
                    fkind = "base";
                    has_type = 1;
                    has_offset = 1;
                } else if (leaf == 0x1409) { /* LF_VFUNCTAB */
                    if (pos + 8 > flen) { incomplete = 1; break; }
                    ftype = rex_rd32(fbuf + pos + 4);
                    next = (pos + 8u + 3u) & ~(size_t)3u;
                    if (next > flen) next = flen;
                    fkind = "vftable_ptr";
                    has_type = 1;
                } else {
                    incomplete = 1;
                    break;
                }
                if (next <= pos && flen > pos) { incomplete = 1; break; }
                total++;
                if (emitted >= PDB_FIELD_EMIT_MAX) {
                    trunc = 1;
                    pos = next;
                    continue;
                }
                if (!first) buf_ch(out, ',');
                first = 0;
                emitted++;
                buf_ch(out, '{');
                int of = 1;
                buf_key(out, "kind", &of);
                buf_json_cstr(out, fkind, strlen(fkind));
                if (nm)
                    buf_str_field(out, "name", nm, nl, &of);
                if (has_type) {
                    buf_hex_field(out, "type_index", ftype, &of);
                    char tbuf[192];
                    size_t tl = pdb_type_label(tos, nto, ftype, tbuf, sizeof tbuf);
                    if (tl) buf_str_field(out, "type", (const uint8_t *)tbuf, tl, &of);
                }
                if (has_offset)
                    buf_hex_field(out, "offset", foff, &of);
                if (has_value) {
                    if (value_signed) buf_i64_field(out, "value", (int64_t)fval, &of);
                    else buf_dec_field(out, "value", fval, &of);
                }
                if (has_group) {
                    buf_dec_field(out, "overloads", overloads, &of);
                    buf_hex_field(out, "method_list", mlist, &of);
                }
                if (fkind && strcmp(fkind, "vftable_ptr") != 0
                    && strcmp(fkind, "method_group") != 0) {
                    buf_hex_field(out, "attributes", fattr, &of);
                    buf_key(out, "access", &of);
                    const char *ac = pdb_access_name(fattr);
                    buf_json_cstr(out, ac, strlen(ac));
                }
                if (strcmp(fkind, "method") == 0) {
                    static const char *mkinds[7] = {
                        "vanilla", "virtual", "static", "friend",
                        "introducing_virtual", "pure_virtual",
                        "pure_introducing_virtual"
                    };
                    uint16_t mk = (fattr >> 2) & 7u;
                    buf_key(out, "method_kind", &of);
                    const char *mkname = mk < 7 ? mkinds[mk] : "unknown";
                    buf_json_cstr(out, mkname, strlen(mkname));
                }
                buf_ch(out, '}');
                pos = next;
            }
        }
    }
    buf_ch(out, ']');
    buf_dec_field(out, "fields_total", total, tf);
    buf_dec_field(out, "fields_emitted", emitted, tf);
    buf_bool_field(out, "fields_truncated", trunc, tf);
    if (incomplete) buf_bool_field(out, "fields_incomplete", 1, tf);
}

static void pdb_emit_types(Buf *out, const PdbFile *p, uint32_t tpi_stream, int *f)
{
    buf_key(out, "type_items", f);
    buf_ch(out, '[');
    uint64_t total = 0, emitted = 0, rec_index = 0, all_records = 0;
    int trunc = 0, parse_err = 0, first = 1;
    uint8_t h[56];
    if (tpi_stream == 0xffffu || !pdb_stream_read(p, tpi_stream, 0, h, 56)) {
        buf_ch(out, ']');
        buf_lit(out, ",\"types_present\":false");
        buf_dec_field(out, "types_total", 0, f);
        buf_dec_field(out, "types_emitted", 0, f);
        buf_bool_field(out, "types_truncated", 0, f);
        return;
    }
    uint32_t hdr_size = rex_rd32(h + 4);
    uint32_t idx_begin = rex_rd32(h + 8);
    uint32_t idx_end = rex_rd32(h + 12);
    uint32_t rec_bytes = rex_rd32(h + 16);
    if (hdr_size < 56 || hdr_size > p->streams[tpi_stream].size) {
        buf_ch(out, ']');
        buf_lit(out, ",\"types_present\":false");
        buf_dec_field(out, "types_total", 0, f);
        buf_dec_field(out, "types_emitted", 0, f);
        buf_bool_field(out, "types_truncated", 0, f);
        return;
    }
    if ((uint64_t)hdr_size + rec_bytes > p->streams[tpi_stream].size)
        rec_bytes = (uint32_t)(p->streams[tpi_stream].size - hdr_size);
    uint8_t *rec = malloc(65536);
    PdbTypeOut *tos = calloc(PDB_TYPE_EMIT_MAX, sizeof *tos);
    PdbFieldListRec *fls = NULL;
    size_t nfls = 0, flcap = 0;
    PdbRd r;
    if (!rec || !tos || !pdb_rd_init(&r, p, tpi_stream) || !pdb_rd_seek(&r, hdr_size)) {
        parse_err = 1;
    } else {
        uint64_t end = (uint64_t)hdr_size + rec_bytes;
        while (r.pos + 4 <= end && r.pos + 4 <= r.size) {
            uint64_t rec_off = r.pos;
            uint16_t rlen = 0, kind = 0;
            if (!pdb_rd_u16(&r, &rlen) || !pdb_rd_u16(&r, &kind)) {
                parse_err = 1;
                break;
            }
            if (rlen < 2) { parse_err = 1; break; }
            size_t plen = rlen - 2;
            if (plen > end - r.pos || plen > r.size - r.pos) {
                parse_err = 1;
                break;
            }
            if (plen > 65536) {
                if (!pdb_rd_skip(&r, plen)) { parse_err = 1; break; }
                rec_index++;
                continue;
            }
            if (kind == 0x1203) { /* LF_FIELDLIST: remember bounded payload location */
                if (nfls < PDB_FIELDLIST_STORE_MAX) {
                    if (nfls == flcap) {
                        size_t ncap = flcap ? flcap * 2 : 64;
                        if (ncap > PDB_FIELDLIST_STORE_MAX) ncap = PDB_FIELDLIST_STORE_MAX;
                        PdbFieldListRec *nf = realloc(fls, ncap * sizeof *fls);
                        if (nf) { fls = nf; flcap = ncap; }
                    }
                    if (nfls < flcap) {
                        fls[nfls].rel = (uint32_t)rec_index;
                        fls[nfls].off = rec_off + 4;
                        fls[nfls].len = (uint32_t)plen;
                        nfls++;
                    }
                }
                if (!pdb_rd_skip(&r, plen)) { parse_err = 1; break; }
                rec_index++;
                continue;
            }
            if (!pdb_rd_read(&r, rec, plen)) { parse_err = 1; break; }
            uint64_t this_idx = rec_index++;
            all_records++;
            const char *kname = pdb_type_kind_name(kind);
            if (!kname) continue;
            total++;
            if (emitted >= PDB_TYPE_EMIT_MAX) {
                trunc = 1;
                continue;
            }
            size_t pos = 0;
            uint64_t size_val = 0;
            uint16_t count = 0, opts = 0;
            uint32_t field_list = 0;
            if (plen < 8) { parse_err = 1; continue; }
            count = rex_rd16(rec);
            opts = rex_rd16(rec + 2);
            field_list = rex_rd32(rec + 4);
            uint32_t underlying = 0;
            if (kind == 0x1507) {
                if (plen < 12) { parse_err = 1; continue; }
                underlying = rex_rd32(rec + 4);
                field_list = rex_rd32(rec + 8);
                pos = 12;
            } else if (kind == 0x1506) {
                pos = 8;
                if (!pdb_cv_numeric(rec, plen, &pos, &size_val)) { parse_err = 1; continue; }
            } else {
                if (plen < 16) { parse_err = 1; continue; }
                pos = 16;
                if (!pdb_cv_numeric(rec, plen, &pos, &size_val)) { parse_err = 1; continue; }
            }
            size_t nl = 0;
            while (pos + nl < plen && rec[pos + nl]) nl++;
            if (pos + nl >= plen || nl > 4096) { parse_err = 1; continue; }
            PdbTypeOut *t = &tos[emitted];
            char *nmcopy = malloc(nl + 1);
            if (!nmcopy) { parse_err = 1; break; }
            memcpy(nmcopy, rec + pos, nl);
            nmcopy[nl] = 0;
            t->type_index = idx_begin + (uint32_t)this_idx;
            t->record_index = this_idx;
            t->kind = kind;
            t->members = count;
            t->properties = opts;
            t->field_list = field_list;
            t->underlying_type = underlying;
            t->size = size_val;
            t->name = nmcopy;
            t->name_len = nl;
            emitted++;
        }
    }
    /* Emit buffered types with bounded field-list resolution. */
    for (uint64_t i = 0; i < emitted; ++i) {
        const PdbTypeOut *t = &tos[i];
        const char *kname = pdb_type_kind_name(t->kind);
        if (!first) buf_ch(out, ',');
        first = 0;
        buf_ch(out, '{');
        int tf = 1;
        buf_hex_field(out, "type_index", t->type_index, &tf);
        buf_dec_field(out, "record_index", t->record_index, &tf);
        buf_key(out, "kind", &tf);
        buf_json_cstr(out, kname, strlen(kname));
        buf_hex_field(out, "record_kind", t->kind, &tf);
        buf_str_field(out, "name", (const uint8_t *)t->name, t->name_len, &tf);
        buf_dec_field(out, "members", t->members, &tf);
        buf_hex_field(out, "properties", t->properties, &tf);
        if (t->kind != 0x1507)
            buf_hex_field(out, "size", t->size, &tf);
        if (t->kind == 0x1507 && t->underlying_type) {
            buf_hex_field(out, "underlying_type", t->underlying_type, &tf);
            char ubuf[192];
            size_t ul = pdb_type_label(tos, (size_t)emitted, t->underlying_type,
                                       ubuf, sizeof ubuf);
            if (ul) buf_str_field(out, "underlying_type_name",
                                  (const uint8_t *)ubuf, ul, &tf);
        }
        if (t->field_list)
            buf_hex_field(out, "field_list", t->field_list, &tf);
        if (rec && t->field_list)
            pdb_emit_type_fields(out, p, tpi_stream, t, tos, (size_t)emitted,
                                 fls, nfls, idx_begin, rec, &tf);
        else {
            buf_key(out, "field_items", &tf);
            buf_lit(out, "[]");
            buf_dec_field(out, "fields_total", 0, &tf);
            buf_dec_field(out, "fields_emitted", 0, &tf);
            buf_bool_field(out, "fields_truncated", 0, &tf);
        }
        buf_ch(out, '}');
    }
    for (uint64_t i = 0; i < emitted; ++i)
        free(tos[i].name);
    free(tos);
    free(fls);
    free(rec);
    buf_ch(out, ']');
    buf_bool_field(out, "types_present", 1, f);
    buf_dec_field(out, "types_total", total, f);
    buf_dec_field(out, "types_emitted", emitted, f);
    buf_dec_field(out, "type_records_total", all_records, f);
    buf_bool_field(out, "types_truncated", total > emitted || trunc, f);
    if (nfls) buf_dec_field(out, "type_field_lists", nfls, f);
    if (parse_err) buf_bool_field(out, "types_parse_error", 1, f);
    buf_hex_field(out, "type_index_begin", idx_begin, f);
    buf_hex_field(out, "type_index_end", idx_end, f);
    buf_dec_field(out, "type_record_bytes", rec_bytes, f);
}


#define PDB_LINE_EMIT_MAX 1024u
#define PDB_LINE_FILE_MAX 128u
#define PDB_LINE_CHK_MAX 256u
#define PDB_LINE_NAME_MAX 384u
#define PDB_LINE_MODULE_MAX 4096u
#define PDB_LINE_C13_BUDGET (16u << 20)
#define PDB_LINE_CHK_BYTES 65536u

typedef struct {
    uint32_t offset;
    uint32_t name_id;
    uint8_t size;
    uint8_t kind;
} PdbChkEntry;

typedef struct {
    char name[PDB_LINE_NAME_MAX];
    size_t len;
} PdbLineFile;

typedef struct {
    uint32_t module;
    uint32_t offset;
    uint32_t line;
    uint32_t line_end;
    uint16_t segment;
    int16_t file_index;
    uint8_t is_stmt;
} PdbLineItem;

static uint32_t pdb_find_names_stream(const PdbFile *p, uint32_t *buf_off,
                                      uint32_t *buf_size)
{
    *buf_off = 0;
    *buf_size = 0;
    if (!p) return 0xffffffffu;
    for (uint32_t i = 0; i < p->nstreams; ++i) {
        const PdbStream *s = &p->streams[i];
        if (s->nil || s->size < 12) continue;
        uint8_t h[12];
        if (!pdb_stream_read(p, i, 0, h, 12)) continue;
        if (rex_rd32(h) != 0xEFFEEFFEu) continue;
        uint32_t sz = rex_rd32(h + 8);
        if (!sz || (uint64_t)12 + sz > s->size) continue;
        *buf_off = 12;
        *buf_size = sz;
        return i;
    }
    return 0xffffffffu;
}

static int pdb_line_names_get(const PdbFile *p, uint32_t ns, uint32_t buf_off,
                              uint32_t buf_size, uint32_t id, char *dst,
                              size_t cap, size_t *outlen)
{
    if (!dst || cap < 2) return 0;
    dst[0] = 0;
    if (outlen) *outlen = 0;
    if (ns == 0xffffffffu || id >= buf_size) return 0;
    size_t want = buf_size - id;
    if (want > cap - 1) want = cap - 1;
    if (!pdb_stream_read(p, ns, buf_off + id, (uint8_t *)dst, want)) return 0;
    const uint8_t *z = memchr(dst, 0, want);
    size_t n = z ? (size_t)(z - (const uint8_t *)dst) : want;
    dst[n] = 0;
    if (outlen) *outlen = n;
    return 1;
}

static int pdb_line_file_index(PdbLineFile *files, size_t *nfiles,
                               const char *name, size_t len)
{
    for (size_t i = 0; i < *nfiles; ++i) {
        if (files[i].len == len && memcmp(files[i].name, name, len) == 0)
            return (int)i;
    }
    if (*nfiles >= PDB_LINE_FILE_MAX) return -1;
    PdbLineFile *f = &files[*nfiles];
    if (len >= sizeof f->name) len = sizeof f->name - 1;
    memcpy(f->name, name, len);
    f->name[len] = 0;
    f->len = len;
    return (int)(*nfiles)++;
}

static int pdb_line_parse_checksums(const PdbFile *p, uint32_t stream,
                                    uint64_t payload_off, uint32_t payload_len,
                                    PdbChkEntry *chk, size_t *nchk)
{
    if (!payload_len || payload_len > PDB_LINE_CHK_BYTES) return 0;
    uint8_t *buf = malloc(payload_len);
    if (!buf) return 0;
    if (!pdb_stream_read(p, stream, payload_off, buf, payload_len)) {
        free(buf);
        return 0;
    }
    size_t pos = 0;
    int ok = 1;
    while (pos + 6 <= payload_len) {
        uint32_t name_id = rex_rd32(buf + pos);
        uint8_t csize = buf[pos + 4];
        uint8_t kind = buf[pos + 5];
        size_t rec = 6u + csize;
        size_t next = (pos + rec + 3u) & ~(size_t)3u;
        if (rec > payload_len - pos || next > payload_len || next <= pos) {
            ok = 0;
            break;
        }
        if (csize > 64) { ok = 0; break; }
        if (*nchk < PDB_LINE_CHK_MAX)
            chk[(*nchk)++] = (PdbChkEntry){
                .offset = (uint32_t)pos, .name_id = name_id,
                .size = csize, .kind = kind,
            };
        pos = next;
    }
    free(buf);
    return ok;
}

static void pdb_line_parse_module(const PdbFile *p, uint32_t stream,
                                  uint64_t region_off, uint64_t region_len,
                                  uint32_t mod_index,
                                  uint32_t names_stream, uint32_t names_off,
                                  uint32_t names_size,
                                  PdbLineFile *files, size_t *nfiles,
                                  PdbLineItem *lines, size_t *nlines,
                                  uint64_t *total_lines, int *trunc,
                                  int *scan_trunc, int *parse_err)
{
    if (!p || stream >= p->nstreams || p->streams[stream].nil) return;
    uint64_t stream_size = p->streams[stream].size;
    if (region_off >= stream_size) { *parse_err = 1; return; }
    uint64_t end = region_off + region_len;
    if (end < region_off || end > stream_size) {
        end = stream_size;
        *parse_err = 1;
    }
    PdbChkEntry chk[PDB_LINE_CHK_MAX];
    size_t nchk = 0;
    /* Pass 1: locate and decode file checksum entries (NameIndex base). */
    uint64_t pos = region_off;
    while (pos + 8 <= end) {
        uint8_t h[8];
        if (!pdb_stream_read(p, stream, pos, h, 8)) { *parse_err = 1; break; }
        uint32_t kind = rex_rd32(h);
        uint32_t len = rex_rd32(h + 4);
        if ((uint64_t)len > end - (pos + 8)) { *parse_err = 1; break; }
        if (kind == 0xf4u) {
            if (!pdb_line_parse_checksums(p, stream, pos + 8, len, chk, &nchk))
                *parse_err = 1;
        }
        uint64_t next = (pos + 8 + len + 3u) & ~(uint64_t)3u;
        if (next <= pos) { *parse_err = 1; break; }
        pos = next;
    }
    /* Pass 2: decode line subsections and bounded line entries. */
    pos = region_off;
    while (pos + 8 <= end && *nlines < PDB_LINE_EMIT_MAX) {
        uint8_t h[8];
        if (!pdb_stream_read(p, stream, pos, h, 8)) { *parse_err = 1; break; }
        uint32_t kind = rex_rd32(h);
        uint32_t len = rex_rd32(h + 4);
        if ((uint64_t)len > end - (pos + 8)) { *parse_err = 1; break; }
        uint64_t payload = pos + 8;
        if (kind == 0xf2u) {
            if (len < 12) {
                *parse_err = 1;
            } else {
                uint8_t fh[12];
                if (!pdb_stream_read(p, stream, payload, fh, 12)) {
                    *parse_err = 1;
                } else {
                    uint32_t reloc_offset = rex_rd32(fh);
                    uint16_t segment = rex_rd16(fh + 4);
                    uint16_t lflags = rex_rd16(fh + 6);
                    uint64_t pend = payload + len;
                    uint64_t cur = payload + 12;
                    while (cur + 12 <= pend) {
                        uint8_t bh[12];
                        if (!pdb_stream_read(p, stream, cur, bh, 12)) {
                            *parse_err = 1;
                            break;
                        }
                        uint32_t name_index = rex_rd32(bh);
                        uint32_t num_lines = rex_rd32(bh + 4);
                        uint32_t block_size = rex_rd32(bh + 8);
                        if (block_size < 12 || (uint64_t)block_size > pend - cur) {
                            *parse_err = 1;
                            break;
                        }
                        uint64_t need = 12ull + (uint64_t)num_lines * 8ull;
                        if (lflags & 1u) need += (uint64_t)num_lines * 4ull;
                        if (need > block_size) {
                            *parse_err = 1;
                            break;
                        }
                        int file_index = -1;
                        char fname[PDB_LINE_NAME_MAX];
                        size_t flen = 0;
                        const PdbChkEntry *ce = NULL;
                        for (size_t ci = 0; ci < nchk; ++ci)
                            if (chk[ci].offset == name_index) { ce = &chk[ci]; break; }
                        if (ce && pdb_line_names_get(p, names_stream, names_off,
                                                     names_size, ce->name_id,
                                                     fname, sizeof fname, &flen)
                            && flen) {
                            file_index = pdb_line_file_index(files, nfiles, fname, flen);
                        }
                        if (*nlines < PDB_LINE_EMIT_MAX) {
                            uint32_t take = num_lines;
                            uint32_t room = (uint32_t)(PDB_LINE_EMIT_MAX - *nlines);
                            if (take > room) { take = room; *trunc = 1; }
                            for (uint32_t li = 0; li < take; ++li) {
                                uint8_t lr[8];
                                if (!pdb_stream_read(p, stream, cur + 12 + (uint64_t)li * 8,
                                                     lr, 8)) {
                                    *parse_err = 1;
                                    break;
                                }
                                uint32_t off = rex_rd32(lr);
                                uint32_t lf = rex_rd32(lr + 4);
                                uint32_t line = lf & 0x00ffffffu;
                                uint32_t delta = (lf >> 24) & 0x7fu;
                                lines[(*nlines)++] = (PdbLineItem){
                                    .module = mod_index,
                                    .offset = reloc_offset + off,
                                    .line = line,
                                    .line_end = line + delta,
                                    .segment = segment,
                                    .file_index = (int16_t)file_index,
                                    .is_stmt = (uint8_t)((lf >> 31) & 1u),
                                };
                            }
                        } else {
                            *trunc = 1;
                        }
                        if (num_lines && *nlines >= PDB_LINE_EMIT_MAX) {
                            /* Keep counting until the budget ends, but avoid work. */
                            *trunc = 1;
                        }
                        if (*total_lines <= UINT64_MAX - num_lines)
                            *total_lines += num_lines;
                        cur += block_size;
                    }
                }
            }
        }
        uint64_t next = (pos + 8 + len + 3u) & ~(uint64_t)3u;
        if (next <= pos) { *parse_err = 1; break; }
        pos = next;
    }
    if (pos < end && *nlines >= PDB_LINE_EMIT_MAX)
        *trunc = 1;
    (void)scan_trunc;
}

static void pdb_emit_lines(Buf *out, const PdbFile *p, uint64_t modi_off,
                           uint64_t modi_size, const PdbSec *secs, size_t nsecs,
                           int *f)
{
    PdbLineItem *lines = calloc(PDB_LINE_EMIT_MAX, sizeof *lines);
    PdbLineFile *files = calloc(PDB_LINE_FILE_MAX, sizeof *files);
    size_t nlines = 0, nfiles = 0;
    uint64_t total_lines = 0, c13_budget = PDB_LINE_C13_BUDGET;
    uint32_t modules_scanned = 0;
    int trunc = 0, scan_trunc = 0, parse_err = 0;
    uint32_t names_off = 0, names_size = 0;
    uint32_t names_stream = pdb_find_names_stream(p, &names_off, &names_size);
    if (!lines || !files) {
        parse_err = 1;
    } else if (modi_size && pdb_stream_read(p, 3, 0, NULL, 0) != 0) {
        PdbRd mr;
        if (!pdb_rd_init(&mr, p, 3) || !pdb_rd_seek(&mr, modi_off)) {
            parse_err = 1;
        } else {
            uint64_t consumed = 0;
            uint32_t mod_index = 0;
            while (consumed + 64 <= modi_size
                   && mod_index < PDB_LINE_MODULE_MAX
                   && nlines < PDB_LINE_EMIT_MAX) {
                uint8_t mh[64];
                if (!pdb_rd_read(&mr, mh, 64)) { parse_err = 1; break; }
                consumed += 64;
                char mname[256], oname[256];
                int t1 = 0, t2 = 0;
                if (!pdb_rd_cstr(&mr, mname, sizeof mname, &t1)
                    || !pdb_rd_cstr(&mr, oname, sizeof oname, &t2)) {
                    parse_err = 1;
                    break;
                }
                consumed = mr.pos - modi_off;
                if (consumed + 64 <= modi_size) {
                    uint64_t pad = (4u - (consumed & 3u)) & 3u;
                    if (pad && consumed + pad + 64 <= modi_size) {
                        if (!pdb_rd_skip(&mr, pad)) { parse_err = 1; break; }
                        consumed += pad;
                    }
                }
                uint16_t stream = rex_rd16(mh + 34);
                uint32_t sym_bytes = rex_rd32(mh + 36);
                uint32_t c11_bytes = rex_rd32(mh + 40);
                uint32_t c13_bytes = rex_rd32(mh + 44);
                if (c13_bytes && stream < p->nstreams) {
                    uint64_t roff = (uint64_t)sym_bytes + c11_bytes;
                    if (roff <= p->streams[stream].size) {
                        uint64_t rlen = c13_bytes;
                        if (rlen > c13_budget) { rlen = c13_budget; scan_trunc = 1; }
                        if (rlen) {
                            pdb_line_parse_module(p, stream, roff, rlen,
                                                  mod_index, names_stream,
                                                  names_off, names_size,
                                                  files, &nfiles,
                                                  lines, &nlines,
                                                  &total_lines, &trunc,
                                                  &scan_trunc, &parse_err);
                            c13_budget -= rlen;
                        }
                    }
                }
                modules_scanned++;
                mod_index++;
            }
            if (consumed < modi_size) scan_trunc = 1;
        }
    }
    buf_key(out, "line_file_items", f);
    buf_ch(out, '[');
    for (size_t i = 0; i < nfiles; ++i) {
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int ff = 1;
        buf_dec_field(out, "index", i, &ff);
        buf_str_field(out, "name", (const uint8_t *)files[i].name, files[i].len, &ff);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_dec_field(out, "line_files_total", nfiles, f);
    buf_key(out, "line_items", f);
    buf_ch(out, '[');
    for (size_t i = 0; i < nlines; ++i) {
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int lf = 1;
        buf_dec_field(out, "index", i, &lf);
        buf_dec_field(out, "module", lines[i].module, &lf);
        buf_dec_field(out, "segment", lines[i].segment, &lf);
        buf_hex_field(out, "offset", lines[i].offset, &lf);
        uint64_t rva = 0;
        if (pdb_rva_for(secs, nsecs, lines[i].segment, lines[i].offset, &rva))
            buf_hex_field(out, "rva", rva, &lf);
        buf_dec_field(out, "line", lines[i].line, &lf);
        if (lines[i].line_end != lines[i].line)
            buf_dec_field(out, "line_end", lines[i].line_end, &lf);
        buf_bool_field(out, "is_stmt", lines[i].is_stmt, &lf);
        if (lines[i].file_index >= 0)
            buf_dec_field(out, "file_index", (uint64_t)lines[i].file_index, &lf);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_dec_field(out, "lines_total", total_lines, f);
    buf_dec_field(out, "lines_emitted", nlines, f);
    buf_bool_field(out, "lines_truncated", trunc, f);
    buf_dec_field(out, "line_modules_scanned", modules_scanned, f);
    if (scan_trunc) buf_bool_field(out, "lines_scan_truncated", 1, f);
    if (parse_err) buf_bool_field(out, "lines_parse_error", 1, f);
    free(lines);
    free(files);
}

typedef struct {
    int found;
    int parse_err;
    int scan_trunc;
    uint32_t module, segment, line, line_end;
    uint16_t column, column_end;
    uint64_t offset, rva;
    uint8_t is_stmt;
    char file[PDB_LINE_NAME_MAX];
    size_t file_len;
} PdbLineHit;

static void pdb_line_lookup_module(const PdbFile *p, uint32_t stream,
                                   uint64_t region_off, uint64_t region_len,
                                   uint32_t mod_index, const PdbSec *secs,
                                   size_t nsecs, uint32_t names_stream,
                                   uint32_t names_off, uint32_t names_size,
                                   uint64_t target_rva, PdbLineHit *hit,
                                   int *parse_err, int *scan_trunc)
{
    if (!p || stream >= p->nstreams || p->streams[stream].nil) return;
    uint64_t stream_size = p->streams[stream].size;
    if (region_off >= stream_size) { *parse_err = 1; return; }
    uint64_t end = region_off + region_len;
    if (end < region_off || end > stream_size) {
        end = stream_size;
        *parse_err = 1;
    }
    PdbChkEntry chk[PDB_LINE_CHK_MAX];
    size_t nchk = 0;
    uint64_t pos = region_off;
    while (pos + 8 <= end) {
        uint8_t h[8];
        if (!pdb_stream_read(p, stream, pos, h, 8)) { *parse_err = 1; break; }
        uint32_t kind = rex_rd32(h), len = rex_rd32(h + 4);
        if ((uint64_t)len > end - (pos + 8)) { *parse_err = 1; break; }
        if (kind == 0xf4u) {
            if (!pdb_line_parse_checksums(p, stream, pos + 8, len, chk, &nchk))
                *parse_err = 1;
        }
        uint64_t next = (pos + 8 + len + 3u) & ~(uint64_t)3u;
        if (next <= pos) { *parse_err = 1; break; }
        pos = next;
    }
    pos = region_off;
    while (pos + 8 <= end) {
        uint8_t h[8];
        if (!pdb_stream_read(p, stream, pos, h, 8)) { *parse_err = 1; break; }
        uint32_t kind = rex_rd32(h), len = rex_rd32(h + 4);
        if ((uint64_t)len > end - (pos + 8)) { *parse_err = 1; break; }
        uint64_t payload = pos + 8;
        if (kind == 0xf2u && len >= 12) {
            uint8_t fh[12];
            if (!pdb_stream_read(p, stream, payload, fh, 12)) { *parse_err = 1; break; }
            uint32_t reloc_off = rex_rd32(fh);
            uint16_t seg = rex_rd16(fh + 4);
            uint16_t lflags = rex_rd16(fh + 6);
            uint32_t code_size = rex_rd32(fh + 8);
            uint64_t sec_va = 0;
            if (!seg || seg > nsecs) sec_va = UINT64_MAX;
            else sec_va = secs[seg - 1].virtual_address;
            uint64_t frag_va = sec_va == UINT64_MAX ? UINT64_MAX : sec_va + reloc_off;
            uint64_t frag_end = frag_va == UINT64_MAX || frag_va > UINT64_MAX - code_size
                              ? UINT64_MAX : frag_va + code_size;
            if (frag_va != UINT64_MAX && target_rva >= frag_va && target_rva < frag_end) {
                uint64_t rel = target_rva - frag_va;
                uint64_t pend = payload + len;
                uint64_t cur = payload + 12;
                while (cur + 12 <= pend) {
                    uint8_t bh[12];
                    if (!pdb_stream_read(p, stream, cur, bh, 12)) { *parse_err = 1; break; }
                    uint32_t name_index = rex_rd32(bh);
                    uint32_t num_lines = rex_rd32(bh + 4);
                    uint32_t block_size = rex_rd32(bh + 8);
                    if (block_size < 12 || (uint64_t)block_size > pend - cur) {
                        *parse_err = 1;
                        break;
                    }
                    uint64_t need = 12ull + (uint64_t)num_lines * 8ull;
                    if (lflags & 1u) need += (uint64_t)num_lines * 4ull;
                    if (need > block_size) { *parse_err = 1; break; }
                    if (num_lines && num_lines <= (block_size - 12) / 8) {
                        uint32_t best = 0;
                        int have_best = 0;
                        uint32_t best_off = 0, best_flags = 0;
                        uint64_t lpos = cur + 12;
                        for (uint32_t li = 0; li < num_lines; ++li) {
                            uint8_t lr[8];
                            if (!pdb_stream_read(p, stream, lpos + (uint64_t)li * 8, lr, 8))
                                break;
                            uint32_t off = rex_rd32(lr);
                            uint32_t lf = rex_rd32(lr + 4);
                            if ((uint64_t)off <= rel) {
                                best = li;
                                have_best = 1;
                                best_off = off;
                                best_flags = lf;
                            } else if (have_best) {
                                break;
                            }
                        }
                        if (have_best) {
                            const PdbChkEntry *ce = NULL;
                            for (size_t ci = 0; ci < nchk; ++ci)
                                if (chk[ci].offset == name_index) { ce = &chk[ci]; break; }
                            hit->found = 1;
                            hit->module = mod_index;
                            hit->segment = seg;
                            hit->offset = (uint64_t)reloc_off + best_off;
                            hit->rva = frag_va + best_off;
                            hit->line = best_flags & 0x00ffffffu;
                            hit->line_end = hit->line + ((best_flags >> 24) & 0x7fu);
                            hit->is_stmt = (uint8_t)((best_flags >> 31) & 1u);
                            hit->file_len = 0;
                            hit->file[0] = 0;
                            if (ce && pdb_line_names_get(p, names_stream, names_off,
                                                         names_size, ce->name_id,
                                                         hit->file, sizeof hit->file,
                                                         &hit->file_len)) {
                                /* got file name */
                            }
                            if (lflags & 1u) {
                                uint64_t colpos = cur + 12 + (uint64_t)num_lines * 8
                                                + (uint64_t)best * 4;
                                if (colpos + 4 <= cur + block_size) {
                                    uint8_t cb[4];
                                    if (pdb_stream_read(p, stream, colpos, cb, 4)) {
                                        hit->column = rex_rd16(cb);
                                        hit->column_end = rex_rd16(cb + 2);
                                    }
                                }
                            }
                            return;
                        }
                    }
                    cur += block_size;
                }
            }
        }
        uint64_t next = (pos + 8 + len + 3u) & ~(uint64_t)3u;
        if (next <= pos) { *parse_err = 1; break; }
        pos = next;
    }
    (void)scan_trunc;
}

static int pdb_path_is_pdb(const uint8_t *path, size_t path_len)
{
    if (!path || !path_len || path_len >= 4096 || memchr(path, 0, path_len))
        return 0;
    char name[4096];
    memcpy(name, path, path_len);
    name[path_len] = 0;
    int fd = open(name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return 0;
    uint8_t h[32];
    ssize_t r = read(fd, h, 32);
    close(fd);
    return r == 32 && memcmp(h, PDB7_MAGIC, 32) == 0;
}

static int emit_pdb_line_query(Buf *out, const uint8_t *path, size_t path_len,
                               uint64_t target_rva)
{
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    PdbFile p;
    if (!pdb_msf_open(map, sz, &p)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_hex_field(out, "va", target_rva, &f);
    buf_str_field(out, "address_space", (const uint8_t *)"rva", 3, &f);
    uint32_t names_off = 0, names_size = 0;
    uint32_t names_stream = pdb_find_names_stream(&p, &names_off, &names_size);
    uint32_t sec_stream = 0xffffu;
    uint8_t dh[64];
    if (p.nstreams > 3 && pdb_stream_read(&p, 3, 0, dh, 64)) {
        uint32_t optsz = rex_rd32(dh + 48);
        uint64_t dbi_sz = p.streams[3].size;
        if (optsz && optsz <= dbi_sz && (dbi_sz - optsz) >= 64 && (optsz % 2) == 0) {
            uint32_t nopt = optsz / 2;
            if (nopt > 32) nopt = 32;
            uint8_t optb[64];
            if (nopt > 5 && pdb_stream_read(&p, 3, dbi_sz - optsz, optb, nopt * 2))
                sec_stream = rex_rd16(optb + 10);
        }
    }
    PdbSec secs[256];
    size_t nsecs = 0;
    if (sec_stream != 0xffffu)
        pdb_parse_sections(&p, sec_stream, secs, 256, &nsecs);
    PdbLineHit hit;
    memset(&hit, 0, sizeof hit);
    int parse_err = 0, scan_trunc = 0;
    uint32_t sym_stream_index = rex_rd16(dh + 20);
    (void)sym_stream_index;
    uint32_t ms = rex_rd32(dh + 24);
    uint64_t modi_off = 64, modi_size = 0;
    if (ms && (uint64_t)64 + ms <= p.streams[3].size && ms < (16u << 20)) {
        modi_off = 64;
        modi_size = ms;
    }
    if (modi_size) {
        PdbRd mr;
        if (pdb_rd_init(&mr, &p, 3) && pdb_rd_seek(&mr, modi_off)) {
            uint64_t consumed = 0;
            uint32_t mod_index = 0;
            uint64_t budget = PDB_LINE_C13_BUDGET;
            while (consumed + 64 <= modi_size && mod_index < PDB_LINE_MODULE_MAX
                   && !hit.found) {
                uint8_t mh[64];
                if (!pdb_rd_read(&mr, mh, 64)) { parse_err = 1; break; }
                consumed += 64;
                char mn[256], on[256];
                if (!pdb_rd_cstr(&mr, mn, sizeof mn, NULL)
                    || !pdb_rd_cstr(&mr, on, sizeof on, NULL)) {
                    parse_err = 1;
                    break;
                }
                consumed = mr.pos - modi_off;
                if (consumed + 64 <= modi_size) {
                    uint64_t pad = (4u - (consumed & 3u)) & 3u;
                    if (pad && consumed + pad + 64 <= modi_size) {
                        if (!pdb_rd_skip(&mr, pad)) { parse_err = 1; break; }
                        consumed += pad;
                    }
                }
                uint16_t stream = rex_rd16(mh + 34);
                uint32_t sym_bytes = rex_rd32(mh + 36);
                uint32_t c11_bytes = rex_rd32(mh + 40);
                uint32_t c13_bytes = rex_rd32(mh + 44);
                if (c13_bytes && stream < p.nstreams) {
                    uint64_t roff = (uint64_t)sym_bytes + c11_bytes;
                    if (roff <= p.streams[stream].size) {
                        uint64_t rlen = c13_bytes;
                        if (rlen > budget) { rlen = budget; scan_trunc = 1; }
                        if (rlen) {
                            pdb_line_lookup_module(&p, stream, roff, rlen, mod_index,
                                                   secs, nsecs, names_stream,
                                                   names_off, names_size,
                                                   target_rva, &hit, &parse_err,
                                                   &scan_trunc);
                            budget -= rlen;
                        }
                    }
                }
                mod_index++;
            }
            if (consumed < modi_size) scan_trunc = 1;
        } else {
            parse_err = 1;
        }
    }
    if (hit.found) {
        buf_bool_field(out, "found", 1, &f);
        if (hit.file_len) buf_str_field(out, "file", (const uint8_t *)hit.file, hit.file_len, &f);
        buf_dec_field(out, "module", hit.module, &f);
        buf_dec_field(out, "segment", hit.segment, &f);
        buf_hex_field(out, "offset", hit.offset, &f);
        buf_hex_field(out, "rva", hit.rva, &f);
        buf_dec_field(out, "line", hit.line, &f);
        if (hit.line_end != hit.line) buf_dec_field(out, "line_end", hit.line_end, &f);
        if (hit.column) buf_dec_field(out, "column", hit.column, &f);
        if (hit.column_end) buf_dec_field(out, "column_end", hit.column_end, &f);
        buf_bool_field(out, "is_stmt", hit.is_stmt, &f);
    } else {
        buf_bool_field(out, "found", 0, &f);
        buf_key(out, "reason", &f);
        const char *why = parse_err ? "parse_error" : scan_trunc ? "scan_limit" : "not_covered";
        buf_json_cstr(out, why, strlen(why));
        if (parse_err) buf_bool_field(out, "line_parse_error", 1, &f);
        if (scan_trunc) buf_bool_field(out, "lines_scan_truncated", 1, &f);
    }
    buf_ch(out, '}');
    pdb_msf_close(&p);
    fmt_close_map(map, sz);
    return AN_OK;
}

static int emit_pdb_query(Buf *out, const uint8_t *path, size_t path_len,
                          uint64_t cursor, uint64_t limit,
                          const uint8_t *filter, size_t filter_len)
{
    if (limit == 0) limit = 64;
    if (limit > 512) limit = 512;
    const uint8_t *map = NULL;
    size_t sz = 0;
    int rc = fmt_open_map(path, path_len, &map, &sz);
    if (rc != AN_OK) return rc;
    PdbFile p;
    if (!pdb_msf_open(map, sz, &p)) {
        fmt_close_map(map, sz);
        return AN_ERR_FORMAT;
    }
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_hex_field(out, "size", sz, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, "PDB", 3);
    buf_dec_field(out, "msf_version", 7, &f);
    buf_dec_field(out, "block_size", p.block_size, &f);
    buf_dec_field(out, "num_blocks", p.num_blocks, &f);
    buf_hex_field(out, "num_directory_bytes", p.num_directory_bytes, &f);
    buf_dec_field(out, "streams_total", p.nstreams, &f);
    buf_key(out, "stream_items", &f);
    buf_ch(out, '[');
    uint64_t slim = p.nstreams < 256 ? p.nstreams : 256;
    for (uint64_t i = 0; i < slim; ++i) {
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int sf = 1;
        buf_dec_field(out, "index", i, &sf);
        if (p.streams[i].nil) {
            buf_bool_field(out, "nil", 1, &sf);
        } else {
            buf_hex_field(out, "size", p.streams[i].size, &sf);
            buf_dec_field(out, "blocks", p.streams[i].nblocks, &sf);
        }
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_bool_field(out, "streams_truncated", p.nstreams > slim, &f);

    pdb_emit_info(out, &p, &f);

    /* DBI stream. */
    uint32_t sym_stream = 0xffffu, tpi_stream = 0xffffu, sec_stream = 0xffffu;
    uint64_t modi_off = 64, modi_size = 0;
    int have_dbi = 0;
    buf_key(out, "dbi", &f);
    uint8_t dh[64];
    if (p.nstreams > 3 && pdb_stream_read(&p, 3, 0, dh, 64)
        && (int32_t)rex_rd32(dh) == -1) {
        have_dbi = 1;
        buf_ch(out, '{');
        int df = 1;
        buf_hex_field(out, "version_signature", rex_rd32(dh), &df);
        buf_hex_field(out, "version_header", rex_rd32(dh + 4), &df);
        buf_dec_field(out, "age", rex_rd32(dh + 8), &df);
        buf_dec_field(out, "global_stream_index", rex_rd16(dh + 12), &df);
        uint16_t build = rex_rd16(dh + 14);
        buf_hex_field(out, "build_number", build, &df);
        buf_dec_field(out, "build_major", (build >> 8) & 0x7f, &df);
        buf_dec_field(out, "build_minor", build & 0xff, &df);
        buf_bool_field(out, "new_version_format", (build & 0x8000u) != 0, &df);
        uint16_t pub_stream = rex_rd16(dh + 16);
        buf_dec_field(out, "public_stream_index", pub_stream, &df);
        buf_hex_field(out, "pdb_dll_version", rex_rd16(dh + 18), &df);
        sym_stream = rex_rd16(dh + 20);
        buf_dec_field(out, "sym_record_stream_index", sym_stream, &df);
        buf_dec_field(out, "pdb_dll_rbld", rex_rd16(dh + 22), &df);
        uint32_t ms = rex_rd32(dh + 24), scs = rex_rd32(dh + 28);
        uint32_t sms = rex_rd32(dh + 32), fis = rex_rd32(dh + 36);
        uint32_t tss = rex_rd32(dh + 40), optsz = rex_rd32(dh + 48);
        uint32_t ecs = rex_rd32(dh + 52);
        uint16_t dflags = rex_rd16(dh + 56);
        uint16_t machine = rex_rd16(dh + 58);
        buf_hex_field(out, "flags_raw", dflags, &df);
        buf_key(out, "flags", &df);
        buf_ch(out, '[');
        int fl_first = 1;
        if (dflags & 1u) { buf_json_cstr(out, "incremental_linking", 19); fl_first = 0; }
        if (dflags & 2u) { if (!fl_first) buf_ch(out, ','); buf_json_cstr(out, "stripped", 8); fl_first = 0; }
        if (dflags & 4u) { if (!fl_first) buf_ch(out, ','); buf_json_cstr(out, "has_ctypes", 10); fl_first = 0; }
        buf_ch(out, ']');
        buf_key(out, "machine", &df);
        const char *mn = coff_machine_name(machine);
        buf_json_cstr(out, mn, strlen(mn));
        buf_dec_field(out, "machine_id", machine, &df);
        buf_hex_field(out, "module_substream_size", ms, &df);
        buf_hex_field(out, "section_contrib_size", scs, &df);
        buf_hex_field(out, "section_map_size", sms, &df);
        buf_hex_field(out, "file_info_size", fis, &df);
        buf_hex_field(out, "type_server_size", tss, &df);
        buf_hex_field(out, "optional_debug_header_size", optsz, &df);
        buf_hex_field(out, "ec_substream_size", ecs, &df);
        uint64_t dbi_sz = p.streams[3].size;
        if (ms && (uint64_t)64 + ms <= dbi_sz && ms < (16u << 20)) {
            modi_off = 64;
            modi_size = ms;
        }
        if (optsz && (uint64_t)optsz <= dbi_sz
            && (dbi_sz - optsz) >= 64 && (optsz % 2) == 0) {
            uint64_t ooff = dbi_sz - optsz;
            uint32_t nopt = optsz / 2;
            if (nopt > 32) nopt = 32;
            uint8_t optb[64];
            if (pdb_stream_read(&p, 3, ooff, optb, nopt * 2)) {
                if (nopt > 5) {
                    sec_stream = rex_rd16(optb + 5 * 2);
                }
                buf_dec_field(out, "section_header_stream_index", sec_stream, &df);
            }
        }
        buf_ch(out, '}');
    } else {
        buf_lit(out, "null");
    }
    (void)have_dbi;
    if (have_dbi) {
        uint32_t pub_stream = 0, pub_off = 0;
        uint8_t dh2[64];
        if (pdb_stream_read(&p, 3, 0, dh2, 64)) {
            pub_stream = rex_rd16(dh2 + 16);
            if (pub_stream != 0xffffu) {
                uint8_t ph[28];
                if (pdb_stream_read(&p, pub_stream, 0, ph, 28)) {
                    buf_key(out, "publics", &f);
                    buf_ch(out, '{');
                    int pf = 1;
                    buf_hex_field(out, "sym_hash", rex_rd32(ph), &pf);
                    buf_hex_field(out, "addr_map", rex_rd32(ph + 4), &pf);
                    buf_dec_field(out, "num_thunks", rex_rd32(ph + 8), &pf);
                    buf_dec_field(out, "size_of_thunk", rex_rd32(ph + 12), &pf);
                    buf_dec_field(out, "num_sections", rex_rd32(ph + 24), &pf);
                    buf_ch(out, '}');
                }
                pub_off = 0;
            }
        }
        (void)pub_off;
    }
    pdb_emit_modules(out, &p, modi_size, modi_off, &f);

    PdbSec secs[256];
    size_t nsecs = 0;
    if (sec_stream != 0xffffu)
        pdb_parse_sections(&p, sec_stream, secs, 256, &nsecs);
    pdb_emit_sections(out, secs, nsecs, &f);
    pdb_emit_lines(out, &p, modi_off, modi_size, secs, nsecs, &f);

    int sym_more = 0;
    if (sym_stream != 0xffffu) {
        sym_more = pdb_emit_symbols(out, &p, sym_stream, secs, nsecs, cursor, limit,
                                    filter, filter_len, &f);
    } else {
        buf_key(out, "symbol_items", &f);
        buf_lit(out, "[]");
        buf_dec_field(out, "symbols_offset", cursor, &f);
        buf_dec_field(out, "symbols_emitted", 0, &f);
        buf_dec_field(out, "symbols_total", 0, &f);
        buf_dec_field(out, "symbols_matched", 0, &f);
        buf_bool_field(out, "symbols_truncated", 0, &f);
    }

    tpi_stream = p.nstreams > 2 ? 2 : 0xffffu;
    pdb_emit_types(out, &p, tpi_stream, &f);

    buf_key(out, "stop_reason", &f);
    buf_json_cstr(out, sym_more ? "page_limit" : "end", sym_more ? 10 : 3);
    buf_ch(out, '}');
    pdb_msf_close(&p);
    fmt_close_map(map, sz);
    return AN_OK;
}
