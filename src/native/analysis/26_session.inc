/* Durable artifacts, resumable sweep jobs, coverage accounting and answer
   provenance/confidence metadata. All storage is local and bounded. */

#include <time.h>
#include <dirent.h>

static int emit_analyze_query(Buf *out);

/* ------------------------------------------------------------------ */
/* Answer metadata (appended centrally by finish_output)              */

static char g_meta_op[40];
static int g_meta_op_len;
static int g_meta_image_open;
static int g_meta_partial;
static unsigned g_meta_conf_permille = 1000;
static char g_req_path[4096];
static size_t g_req_path_len;
static uint64_t g_req_a, g_req_b, g_req_c;
static char g_req_name[512];
static size_t g_req_name_len;

static void session_remember_request(const uint8_t *path, size_t path_len,
                                     uint64_t a, uint64_t b, uint64_t c,
                                     const uint8_t *name, size_t name_len)
{
    g_req_path_len = 0;
    if (path && path_len) {
        if (path_len >= sizeof g_req_path) path_len = sizeof g_req_path - 1;
        memcpy(g_req_path, path, path_len);
        g_req_path_len = path_len;
    }
    g_req_path[g_req_path_len] = 0;
    g_req_a = a;
    g_req_b = b;
    g_req_c = c;
    g_req_name_len = 0;
    if (name && name_len) {
        if (name_len >= sizeof g_req_name) name_len = sizeof g_req_name - 1;
        memcpy(g_req_name, name, name_len);
        g_req_name_len = name_len;
    }
    g_req_name[g_req_name_len] = 0;
}

static void session_begin_query(const uint8_t *op, size_t op_len)
{
    if (!op) op_len = 0;
    if (op_len >= sizeof g_meta_op) op_len = sizeof g_meta_op - 1;
    if (op_len && op) memcpy(g_meta_op, op, op_len);
    g_meta_op[op_len] = 0;
    g_meta_op_len = (int)op_len;
    g_meta_image_open = 0;
    g_meta_partial = 0;
    g_meta_conf_permille = 1000;
}

static void session_note_image_open(void)
{
    g_meta_image_open = 1;
}

static void session_set_partial(unsigned permille)
{
    g_meta_partial = 1;
    if (permille < g_meta_conf_permille)
        g_meta_conf_permille = permille;
}

static const char *session_format_name(void)
{
    if (!g_meta_image_open)
        return NULL;
    if (G.image_format == IMAGE_FMT_PE) {
        if (G.coff_object) return "COFF";
        return G.arch == REX_ARCH_X86_32 ? "PE32" : "PE32+";
    }
    if (G.image_format == IMAGE_FMT_MACHO)
        return "Mach-O";
    if (G.image_format == IMAGE_FMT_ELF)
        return G.elf_class == 1 ? "ELF32" : "ELF64";
    return NULL;
}

/* Return a bitmask of the top-level keys we care about. Parsing JSON strings
   with escapes lets us avoid false matches on nested objects/string values. */
enum {
    META_KEY_PARTIAL = 1,
    META_KEY_PARTIAL_REASONS = 2,
    META_KEY_OBSERVED = 4,
    META_KEY_INFERRED = 8,
    META_KEY_PROVENANCE = 16,
    META_KEY_CONFIDENCE = 32,
    META_KEY_STATUS = 64,
};

static int session_buf_top_keys(const Buf *b)
{
    int mask = 0;
    if (!b || !b->data || b->len < 2 || b->data[0] != '{')
        return mask;
    size_t i = 1;
    int depth = 1;
    while (i < b->len && depth > 0) {
        uint8_t c = b->data[i];
        if (c == '"') {
            size_t ks = ++i;
            int esc = 0;
            while (i < b->len) {
                uint8_t q = b->data[i];
                if (esc) { esc = 0; i++; continue; }
                if (q == '\\') { esc = 1; i++; continue; }
                if (q == '"') break;
                i++;
            }
            size_t ke = i;
            if (i < b->len) i++;
            size_t j = i;
            while (j < b->len && (b->data[j] == ' ' || b->data[j] == '\t'
                                  || b->data[j] == '\n' || b->data[j] == '\r'))
                j++;
            int is_key = depth == 1 && j < b->len && b->data[j] == ':';
            if (is_key) {
                size_t kl = ke - ks;
                const uint8_t *k = b->data + ks;
                if (kl == 7 && memcmp(k, "partial", 7) == 0) mask |= META_KEY_PARTIAL;
                else if (kl == 15 && memcmp(k, "partial_reasons", 15) == 0) mask |= META_KEY_PARTIAL_REASONS;
                else if (kl == 8 && memcmp(k, "observed", 8) == 0) mask |= META_KEY_OBSERVED;
                else if (kl == 8 && memcmp(k, "inferred", 8) == 0) mask |= META_KEY_INFERRED;
                else if (kl == 10 && memcmp(k, "provenance", 10) == 0) mask |= META_KEY_PROVENANCE;
                else if (kl == 10 && memcmp(k, "confidence", 10) == 0) mask |= META_KEY_CONFIDENCE;
                else if (kl == 6 && memcmp(k, "status", 6) == 0) mask |= META_KEY_STATUS;
            }
            continue;
        }
        if (c == '{' || c == '[') depth++;
        else if (c == '}' || c == ']') depth--;
        i++;
    }
    return mask;
}

static int session_heuristic_op(const char *op)
{
    static const char *const names[] = {
        "decompile", "decompile-all", "analyze", "cfg", "callgraph", "refs",
        "callers", "funcs", "func", "ir", "dataflow", "similar", "graph",
        "index", "sig", "bsim", "emu", "debug", "patch-preview", "patch-apply",
        "gaps", "sweep-start"
    };
    for (size_t i = 0; i < sizeof names / sizeof names[0]; ++i)
        if (strcmp(op, names[i]) == 0)
            return 1;
    return 0;
}

static void session_emit_permille(Buf *out, unsigned v)
{
    buf_dec(out, v / 1000);
    buf_ch(out, '.');
    unsigned r = v % 1000;
    buf_ch(out, (char)('0' + (r / 100) % 10));
    buf_ch(out, (char)('0' + (r / 10) % 10));
    buf_ch(out, (char)('0' + r % 10));
}

/* Append generic provenance/confidence/partial fields that are not already
   present at the top level. Existing richer fields from emitters win. */
static void session_append_answer_metadata(void)
{
    if (g_out.failed || g_out.len < 2 || g_out.data[0] != '{')
        return;
    if (g_out.data[g_out.len - 1] != '}')
        return;
    int mask = session_buf_top_keys(&g_out);
    int need_status = !(mask & META_KEY_STATUS);
    int need_partial = !(mask & META_KEY_PARTIAL);
    int need_reasons = !(mask & META_KEY_PARTIAL_REASONS);
    int need_observed = !(mask & META_KEY_OBSERVED);
    int need_inferred = !(mask & META_KEY_INFERRED);
    int need_prov = !(mask & META_KEY_PROVENANCE);
    int need_conf = !(mask & META_KEY_CONFIDENCE);
    if (!need_status && !need_partial && !need_reasons && !need_observed
        && !need_inferred && !need_prov && !need_conf)
        return;
    g_out.len--; /* remove closing brace */
    int first = g_out.len <= 1; /* empty object */
    if (need_status) {
        buf_key(&g_out, "status", &first);
        const char *s = g_meta_partial ? "partial" : "complete";
        buf_json_cstr(&g_out, s, strlen(s));
    }
    if (need_partial) {
        buf_key(&g_out, "partial", &first);
        buf_lit(&g_out, g_meta_partial ? "true" : "false");
    }
    if (need_reasons) {
        buf_key(&g_out, "partial_reasons", &first);
        buf_lit(&g_out, "[]");
    }
    if (need_observed) {
        buf_key(&g_out, "observed", &first);
        buf_lit(&g_out, "[\"file_bytes\"");
        if (g_meta_image_open)
            buf_lit(&g_out, ",\"image_headers\",\"section_table\"");
        buf_ch(&g_out, ']');
    }
    if (need_inferred) {
        buf_key(&g_out, "inferred", &first);
        if (g_meta_image_open && session_heuristic_op(g_meta_op))
            buf_lit(&g_out, "[\"control_flow_recovery\",\"static_analysis\"]");
        else
            buf_lit(&g_out, "[]");
    }
    if (need_prov) {
        buf_key(&g_out, "provenance", &first);
        buf_lit(&g_out, "{\"engine\":\"rex\",\"version\":\"0.2.0\",\"mode\":\"static_readonly\",\"query\":");
        buf_json_cstr(&g_out, g_meta_op, (size_t)g_meta_op_len);
        const char *fmt = session_format_name();
        if (fmt) {
            buf_lit(&g_out, ",\"format\":");
            buf_json_cstr(&g_out, fmt, strlen(fmt));
        }
        const char *arch = g_meta_image_open ? rex_arch_name(G.arch) : NULL;
        if (arch && strcmp(arch, "unknown") != 0) {
            buf_lit(&g_out, ",\"arch\":");
            buf_json_cstr(&g_out, arch, strlen(arch));
        }
        buf_ch(&g_out, '}');
    }
    if (need_conf) {
        buf_key(&g_out, "confidence", &first);
        buf_lit(&g_out, "{\"min\":");
        session_emit_permille(&g_out, g_meta_conf_permille);
        buf_lit(&g_out, ",\"abi_assumed_calls\":0,\"heuristic_arity_calls\":0,"
                        "\"live_unknown_values\":0,\"unstructured_edges\":0}");
    }
    buf_ch(&g_out, '}');
}

/* Extract a scalar JSON value for a top-level key. Returns 1 and stores a
   dequoted string/number without surrounding quotes. */
static int session_top_value(const Buf *b, const char *key,
                             char *out, size_t cap)
{
    if (!b || !b->data || b->len < 2 || b->data[0] != '{')
        return 0;
    size_t klen = strlen(key);
    size_t i = 1;
    int depth = 1;
    while (i < b->len && depth > 0) {
        uint8_t c = b->data[i];
        if (c == '"') {
            size_t ks = ++i;
            int esc = 0;
            while (i < b->len) {
                uint8_t q = b->data[i];
                if (esc) { esc = 0; i++; continue; }
                if (q == '\\') { esc = 1; i++; continue; }
                if (q == '"') break;
                i++;
            }
            size_t ke = i;
            if (i < b->len) i++;
            size_t j = i;
            while (j < b->len && (b->data[j] == ' ' || b->data[j] == '\t'
                                  || b->data[j] == '\n' || b->data[j] == '\r'))
                j++;
            if (depth == 1 && j < b->len && b->data[j] == ':'
                && ke - ks == klen && memcmp(b->data + ks, key, klen) == 0) {
                j++;
                while (j < b->len && (b->data[j] == ' ' || b->data[j] == '\t'
                                      || b->data[j] == '\n' || b->data[j] == '\r'))
                    j++;
                if (j >= b->len) return 0;
                size_t vs = j;
                size_t ve = j;
                if (b->data[j] == '"') {
                    vs = ++j;
                    int e2 = 0;
                    while (j < b->len) {
                        uint8_t q = b->data[j];
                        if (e2) { e2 = 0; j++; continue; }
                        if (q == '\\') { e2 = 1; j++; continue; }
                        if (q == '"') break;
                        j++;
                    }
                    ve = j;
                } else {
                    while (j < b->len && b->data[j] != ',' && b->data[j] != '}'
                           && b->data[j] != ' ' && b->data[j] != '\n')
                        j++;
                    ve = j;
                }
                if (!out || cap == 0) return 1;
                size_t n = ve - vs;
                if (n >= cap) n = cap - 1;
                memcpy(out, b->data + vs, n);
                out[n] = 0;
                return 1;
            }
            continue;
        }
        if (c == '{' || c == '[') depth++;
        else if (c == '}' || c == ']') depth--;
        i++;
    }
    return 0;
}

/* Append a ready-to-replay MCP next_call for paged answers that expose
   next_cursor/next_line but did not emit one themselves. */
static void session_append_next_call(void)
{
    if (g_out.failed || g_out.len < 2 || g_out.data[0] != '{'
        || g_out.data[g_out.len - 1] != '}')
        return;
    int mask = session_buf_top_keys(&g_out);
    (void)mask;
    char cur[80];
    int have_cur = session_top_value(&g_out, "next_cursor", cur, sizeof cur);
    char nextline[32];
    int have_line = session_top_value(&g_out, "next_line", nextline, sizeof nextline);
    if (!have_cur && !have_line) return;
    /* Do not duplicate an existing next_call. */
    if (session_top_value(&g_out, "next_call", NULL, 0)) return;
    const char *tool = NULL;
    int cursor_kind = 0; /* 1 hex cursor string, 2 decimal line_start */
    const char *val = have_cur ? cur : nextline;
    if (have_cur) cursor_kind = 1;
    if (strcmp(g_meta_op, "funcs") == 0) tool = "list_functions";
    else if (strcmp(g_meta_op, "search") == 0) tool = "search";
    else if (strcmp(g_meta_op, "refs") == 0) tool = "references";
    else if (strcmp(g_meta_op, "callers") == 0) tool = "callers";
    else if (strcmp(g_meta_op, "cfg") == 0) tool = "function_cfg";
    else if (strcmp(g_meta_op, "decompile") == 0 && have_line) { tool = "decompile"; cursor_kind = 2; }
    else if (strcmp(g_meta_op, "decompile-all") == 0) tool = "decompile_all";
    else if (strcmp(g_meta_op, "wstrings") == 0) tool = "wstrings";
    else if (strcmp(g_meta_op, "relocs") == 0) tool = "relocations";
    else if (strcmp(g_meta_op, "resolve") == 0) tool = "resolve_imports";
    else if (strcmp(g_meta_op, "btf") == 0) tool = "btf";
    else if (strcmp(g_meta_op, "go") == 0) tool = "go_symbols";
    else if (strcmp(g_meta_op, "ar") == 0) tool = "archive_members";
    else if (strcmp(g_meta_op, "plt") == 0) tool = "plt";
    else if (strcmp(g_meta_op, "dwarf") == 0) tool = "dwarf";
    else if (strcmp(g_meta_op, "coverage") == 0 || strcmp(g_meta_op, "gaps") == 0) tool = "coverage_gaps";
    if (!tool) return;
    g_out.len--; /* closing brace */
    buf_lit(&g_out, ",\"next_call\":{\"tool\":");
    buf_json_cstr(&g_out, tool, strlen(tool));
    buf_lit(&g_out, ",\"arguments\":{\"path\":");
    buf_json_str(&g_out, (const uint8_t *)g_req_path, g_req_path_len);
    if (strcmp(tool, "search") == 0) {
        const char *mode = g_req_a == 0 ? "string" : g_req_a == 1 ? "symbol" : "bytes";
        buf_lit(&g_out, ",\"mode\":");
        buf_json_cstr(&g_out, mode, strlen(mode));
        buf_lit(&g_out, ",\"query\":");
        buf_json_str(&g_out, (const uint8_t *)g_req_name, g_req_name_len);
    } else if (strcmp(tool, "decompile") == 0) {
        buf_lit(&g_out, ",\"va\":");
        buf_hex_str(&g_out, g_req_a);
        buf_lit(&g_out, ",\"line_start\":");
        buf_lit(&g_out, val);
        buf_lit(&g_out, ",\"line_limit\":");
        buf_dec(&g_out, g_req_c ? g_req_c : 8192);
        buf_ch(&g_out, '}');
        buf_lit(&g_out, "}}");
        return;
    } else if (strcmp(tool, "references") == 0 || strcmp(tool, "callers") == 0
               || strcmp(tool, "function_cfg") == 0) {
        buf_lit(&g_out, ",\"va\":");
        buf_hex_str(&g_out, g_req_a);
    } else if (strcmp(tool, "resolve_imports") == 0 || strcmp(tool, "btf") == 0
               || strcmp(tool, "go_symbols") == 0 || strcmp(tool, "dwarf") == 0
               || strcmp(tool, "list_functions") == 0) {
        if (g_req_name_len) {
            buf_lit(&g_out, ",\"name\":");
            buf_json_str(&g_out, (const uint8_t *)g_req_name, g_req_name_len);
        }
    }
    if (cursor_kind == 2) {
        buf_lit(&g_out, ",\"line_start\":");
        buf_lit(&g_out, val);
    } else {
        buf_lit(&g_out, ",\"cursor\":");
        buf_json_cstr(&g_out, val, strlen(val));
    }
    if (strcmp(tool, "list_functions") == 0 || strcmp(tool, "references") == 0
        || strcmp(tool, "callers") == 0 || strcmp(tool, "function_cfg") == 0
        || strcmp(tool, "decompile_all") == 0 || strcmp(tool, "wstrings") == 0
        || strcmp(tool, "relocations") == 0 || strcmp(tool, "resolve_imports") == 0
        || strcmp(tool, "btf") == 0 || strcmp(tool, "go_symbols") == 0
        || strcmp(tool, "archive_members") == 0 || strcmp(tool, "plt") == 0
        || strcmp(tool, "dwarf") == 0 || strcmp(tool, "search") == 0
        || strcmp(tool, "coverage_gaps") == 0) {
        uint64_t lim;
        if (strcmp(tool, "references") == 0 || strcmp(tool, "callers") == 0
            || strcmp(tool, "function_cfg") == 0)
            lim = g_req_c ? g_req_c : 64;
        else if (strcmp(tool, "search") == 0 || strcmp(tool, "wstrings") == 0
                 || strcmp(tool, "btf") == 0 || strcmp(tool, "go_symbols") == 0)
            lim = g_req_c ? g_req_c : g_req_b;
        else
            lim = g_req_b;
        if (lim) {
            buf_lit(&g_out, ",\"limit\":");
            buf_dec(&g_out, lim);
        }
    }
    if (strcmp(tool, "decompile_all") == 0) {
        buf_lit(&g_out, ",\"line_limit\":");
        buf_dec(&g_out, g_req_c ? g_req_c : 128);
    }
    buf_lit(&g_out, "}}");
    buf_ch(&g_out, '}');
}

/* ------------------------------------------------------------------ */
/* Hashing and local store helpers                                    */

typedef struct {
    uint32_t state[8];
    uint64_t bits;
    uint8_t block[64];
    size_t used;
} SessionSha256;

static inline uint32_t session_rotr(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32 - n));
}

static void session_sha256_transform(SessionSha256 *s, const uint8_t *p)
{
    static const uint32_t k[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t w[64];
    for (int i = 0; i < 16; ++i)
        w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16)
             | ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = session_rotr(w[i - 15], 7) ^ session_rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = session_rotr(w[i - 2], 17) ^ session_rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = s->state[0], b = s->state[1], c = s->state[2], d = s->state[3];
    uint32_t e = s->state[4], f = s->state[5], g = s->state[6], h = s->state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = session_rotr(e, 6) ^ session_rotr(e, 11) ^ session_rotr(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + k[i] + w[i];
        uint32_t S0 = session_rotr(a, 2) ^ session_rotr(a, 13) ^ session_rotr(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    s->state[0] += a; s->state[1] += b; s->state[2] += c; s->state[3] += d;
    s->state[4] += e; s->state[5] += f; s->state[6] += g; s->state[7] += h;
}

static void session_sha256_hex(const uint8_t *data, size_t len, char out[65])
{
    SessionSha256 s;
    memset(&s, 0, sizeof s);
    s.state[0] = 0x6a09e667u; s.state[1] = 0xbb67ae85u;
    s.state[2] = 0x3c6ef372u; s.state[3] = 0xa54ff53au;
    s.state[4] = 0x510e527fu; s.state[5] = 0x9b05688cu;
    s.state[6] = 0x1f83d9abu; s.state[7] = 0x5be0cd19u;
    s.bits = (uint64_t)len * 8ull;
    const uint8_t *p = data;
    size_t left = len;
    if (data && left >= 64) {
        while (left >= 64) {
            session_sha256_transform(&s, p);
            p += 64;
            left -= 64;
        }
    }
    if (left) memcpy(s.block, p, left);
    s.block[left++] = 0x80;
    if (left > 56) {
        memset(s.block + left, 0, 64 - left);
        session_sha256_transform(&s, s.block);
        left = 0;
    }
    memset(s.block + left, 0, 56 - left);
    for (int i = 0; i < 8; ++i)
        s.block[56 + i] = (uint8_t)(s.bits >> (56 - i * 8));
    session_sha256_transform(&s, s.block);
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 8; ++i) {
        uint32_t v = s.state[i];
        for (int k = 0; k < 8; ++k)
            out[i * 8 + k] = hx[(v >> (28 - k * 4)) & 15];
    }
    out[64] = 0;
}

static uint64_t session_fnv64(const uint8_t *p, size_t n)
{
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < n; ++i) {
        h ^= p[i];
        h *= 1099511628211ull;
    }
    return h;
}

typedef struct {
    int valid;
    uint64_t path_hash, dev, ino, size;
    int64_t mtime_sec, mtime_nsec, ctime_sec, ctime_nsec;
    char hex[65];
} SessionBinIdCache;
static SessionBinIdCache g_session_binid;

static int session_binary_id(char out[65])
{
    if (!G.path_len) return 0;
    uint64_t ph = graph_path_hash((const uint8_t *)G.path, G.path_len);
    if (!(g_session_binid.valid
          && g_session_binid.path_hash == ph
          && g_session_binid.dev == G.identity_dev
          && g_session_binid.ino == G.identity_ino
          && g_session_binid.size == G.size
          && g_session_binid.mtime_sec == G.identity_mtime_sec
          && g_session_binid.mtime_nsec == G.identity_mtime_nsec
          && g_session_binid.ctime_sec == G.identity_ctime_sec
          && g_session_binid.ctime_nsec == G.identity_ctime_nsec)) {
        session_sha256_hex(G.map, (size_t)G.size, g_session_binid.hex);
        g_session_binid.valid = 1;
        g_session_binid.path_hash = ph;
        g_session_binid.dev = G.identity_dev;
        g_session_binid.ino = G.identity_ino;
        g_session_binid.size = G.size;
        g_session_binid.mtime_sec = G.identity_mtime_sec;
        g_session_binid.mtime_nsec = G.identity_mtime_nsec;
        g_session_binid.ctime_sec = G.identity_ctime_sec;
        g_session_binid.ctime_nsec = G.identity_ctime_nsec;
    }
    memcpy(out, g_session_binid.hex, 65);
    return 1;
}

static int session_cached_binary_id(const char *path, size_t path_len, char out[65])
{
    /* Reuse the live image hash when the path matches. */
    if (G.path_len == path_len && path_len && memcmp(G.path, path, path_len) == 0
        && session_binary_id(out))
        return 1;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return 0;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        close(fd);
        return 0;
    }
    size_t sz = (size_t)st.st_size;
    if (sz > (512ull << 20)) { close(fd); return 0; }
    SessionSha256 s;
    memset(&s, 0, sizeof s);
    s.state[0] = 0x6a09e667u; s.state[1] = 0xbb67ae85u;
    s.state[2] = 0x3c6ef372u; s.state[3] = 0xa54ff53au;
    s.state[4] = 0x510e527fu; s.state[5] = 0x9b05688cu;
    s.state[6] = 0x1f83d9abu; s.state[7] = 0x5be0cd19u;
    s.bits = (uint64_t)sz * 8ull;
    uint8_t buf[65536];
    size_t rem = sz;
    int ok = 1;
    while (rem > 0) {
        size_t want = rem < sizeof buf ? rem : sizeof buf;
        size_t got = 0;
        while (got < want) {
            ssize_t r = read(fd, buf + got, want - got);
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0) { ok = 0; break; }
            got += (size_t)r;
        }
        if (!ok) break;
        rem -= got;
        size_t pos = 0;
        if (s.used) {
            size_t need = 64 - s.used;
            size_t take = got < need ? got : need;
            memcpy(s.block + s.used, buf, take);
            s.used += take;
            pos += take;
            if (s.used == 64) {
                session_sha256_transform(&s, s.block);
                s.used = 0;
            }
        }
        while (pos + 64 <= got) {
            session_sha256_transform(&s, buf + pos);
            pos += 64;
        }
        if (pos < got) {
            s.used = got - pos;
            memcpy(s.block, buf + pos, s.used);
        }
    }
    close(fd);
    if (!ok) return 0;
    size_t left = s.used;
    s.block[left++] = 0x80;
    if (left > 56) {
        memset(s.block + left, 0, 64 - left);
        session_sha256_transform(&s, s.block);
        left = 0;
    }
    memset(s.block + left, 0, 56 - left);
    for (int i = 0; i < 8; ++i)
        s.block[56 + i] = (uint8_t)(s.bits >> (56 - i * 8));
    session_sha256_transform(&s, s.block);
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 8; ++i) {
        uint32_t v = s.state[i];
        for (int k = 0; k < 8; ++k)
            out[i * 8 + k] = hx[(v >> (28 - k * 4)) & 15];
    }
    out[64] = 0;
    return 1;
}

static int session_subdir(char *out, size_t cap, const char *sub, int create)
{
    char base[3072];
    graph_cache_dir(base, sizeof base);
    snprintf(out, cap, "%s/%s", base, sub);
    if (create && !graph_mkdir_p(out))
        return 0;
    return 1;
}

static int session_write_all(int fd, const void *data, size_t n)
{
    const uint8_t *p = data;
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, p + off, n - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return 0;
        }
        off += (size_t)w;
    }
    return 1;
}

static int session_write_atomic(const char *path, const void *data, size_t len)
{
    char tmp[4096];
    snprintf(tmp, sizeof tmp, "%s.tmp.%u", path, (unsigned)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return 0;
    int ok = session_write_all(fd, data, len);
    if (close(fd) != 0) ok = 0;
    if (!ok) { unlink(tmp); return 0; }
    if (rename(tmp, path) != 0) { unlink(tmp); return 0; }
    return 1;
}

static int session_read_file_bounded(const char *path, size_t max_len,
                                     uint8_t **data_out, size_t *len_out)
{
    *data_out = NULL;
    *len_out = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return 0;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0
        || (uint64_t)st.st_size > max_len) {
        close(fd);
        return 0;
    }
    size_t sz = (size_t)st.st_size;
    uint8_t *buf = malloc(sz ? sz : 1);
    if (!buf) { close(fd); return 0; }
    size_t got = 0;
    while (got < sz) {
        ssize_t r = read(fd, buf + got, sz - got);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(fd);
    if (got != sz) { free(buf); return 0; }
    *data_out = buf;
    *len_out = sz;
    return 1;
}

static int session_valid_id(const uint8_t *s, size_t n)
{
    if (!s || n < 1 || n > 96) return 0;
    for (size_t i = 0; i < n; ++i) {
        uint8_t c = s[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
            || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.')
            continue;
        return 0;
    }
    if (memmem(s, n, "..", 2) != NULL)
        return 0;
    return 1;
}

/* ------------------------------------------------------------------ */
/* Named artifacts                                                    */

#define SESSION_ART_MAGIC "REXART1"
#define SESSION_ART_VERSION 1u

typedef struct {
    char magic[8];
    uint32_t version;
    uint32_t kind;
    char artifact_id[96];
    char binary_id[65];
    char kind_name[32];
    char label[128];
    char path[4096];
    uint64_t created;
    uint64_t va;
    uint64_t payload_size;
    uint64_t query_hash;
} SessionArtifactHdr;

static int session_artifact_path(char *out, size_t cap, const char *id, int create)
{
    char dir[3072];
    if (!session_subdir(dir, sizeof dir, "artifacts", create))
        return 0;
    snprintf(out, cap, "%s/%s.art", dir, id);
    return 1;
}

static const char *session_kind_name(uint32_t kind)
{
    switch (kind) {
    case 1: return "decompilation";
    case 2: return "analysis";
    case 3: return "graph";
    case 4: return "artifact";
    default: return "artifact";
    }
}

static int session_artifact_save_buf(uint32_t kind, const uint8_t *payload,
                                     size_t payload_len, uint64_t va,
                                     const uint8_t *label, size_t label_len,
                                     char *id_out, size_t id_cap,
                                     char *binid_out, size_t binid_cap)
{
    if (!payload || payload_len > (64u << 20))
        return 0;
    char binid[65];
    if (!session_binary_id(binid))
        return 0;
    uint64_t qh = session_fnv64(payload, payload_len);
    const char *kn = session_kind_name(kind);
    char id[96];
    snprintf(id, sizeof id, "%s-%.12s-%llx-%.12llx", kn != NULL ? (kind == 1 ? "decomp" : kind == 2 ? "analysis" : kind == 3 ? "graph" : "art") : "art",
             binid, (unsigned long long)va, (unsigned long long)qh);
    char path[4096];
    if (!session_artifact_path(path, sizeof path, id, 1))
        return 0;
    SessionArtifactHdr h;
    memset(&h, 0, sizeof h);
    memcpy(h.magic, SESSION_ART_MAGIC, 7);
    h.version = SESSION_ART_VERSION;
    h.kind = kind;
    snprintf(h.artifact_id, sizeof h.artifact_id, "%s", id);
    snprintf(h.binary_id, sizeof h.binary_id, "%s", binid);
    snprintf(h.kind_name, sizeof h.kind_name, "%s", kn);
    size_t ll = label_len < sizeof h.label - 1 ? label_len : sizeof h.label - 1;
    if (label && ll) {
        memcpy(h.label, label, ll);
        h.label[ll] = 0;
    }
    if (G.path_len && G.path_len < sizeof h.path)
        memcpy(h.path, G.path, G.path_len);
    h.created = (uint64_t)time(NULL);
    h.va = va;
    h.payload_size = payload_len;
    h.query_hash = qh;
    size_t total = sizeof h + payload_len;
    uint8_t *buf = malloc(total);
    if (!buf) return 0;
    memcpy(buf, &h, sizeof h);
    memcpy(buf + sizeof h, payload, payload_len);
    int ok = session_write_atomic(path, buf, total);
    free(buf);
    if (!ok) return 0;
    if (id_out && id_cap) snprintf(id_out, id_cap, "%s", id);
    if (binid_out && binid_cap) snprintf(binid_out, binid_cap, "%s", binid);
    return 1;
}

static void session_buf_trim_close(Buf *b)
{
    if (b && !b->failed && b->len > 0 && b->data[b->len - 1] == '}')
        b->len--;
}

static int session_attach_artifact_fields(Buf *answer, const char *id,
                                          const char *binid,
                                          const uint8_t *label, size_t label_len)
{
    session_buf_trim_close(answer);
    int first = answer->len <= 1;
    buf_key(answer, "artifact_id", &first);
    buf_json_cstr(answer, id, strlen(id));
    buf_key(answer, "binary_id", &first);
    buf_json_cstr(answer, binid, strlen(binid));
    buf_key(answer, "saved", &first);
    buf_lit(answer, "true");
    if (label_len) {
        buf_key(answer, "label", &first);
        buf_json_str(answer, label, label_len);
    }
    buf_ch(answer, '}');
    return 1;
}

static int session_attach_decompile_artifact(Buf *answer, uint64_t va,
                                             const uint8_t *label, size_t label_len)
{
    char id[96], binid[65];
    if (!session_artifact_save_buf(1, answer->data, answer->len, va,
                                   label, label_len, id, sizeof id,
                                   binid, sizeof binid))
        return 0;
    return session_attach_artifact_fields(answer, id, binid, label, label_len);
}

static int session_attach_auto_artifact(Buf *answer, uint32_t kind, uint64_t va)
{
    char id[96], binid[65];
    if (!session_artifact_save_buf(kind, answer->data, answer->len, va,
                                   NULL, 0, id, sizeof id, binid, sizeof binid))
        return 0;
    return session_attach_artifact_fields(answer, id, binid, NULL, 0);
}

static int emit_artifact_read_query(Buf *out, const uint8_t *id, size_t id_len,
                                    int decomp_only)
{
    if (!session_valid_id(id, id_len)) return AN_ERR_ARGS;
    char ids[98];
    if (id_len >= 96) return AN_ERR_ARGS;
    memcpy(ids, id, id_len);
    ids[id_len] = 0;
    char path[4096];
    if (!session_artifact_path(path, sizeof path, ids, 0)) return AN_ERR_IO;
    uint8_t *raw = NULL;
    size_t rawlen = 0;
    if (!session_read_file_bounded(path, (64u << 20) + sizeof(SessionArtifactHdr),
                                   &raw, &rawlen))
        return AN_ERR_NOT_FOUND;
    if (rawlen < sizeof(SessionArtifactHdr)) { free(raw); return AN_ERR_FORMAT; }
    SessionArtifactHdr h;
    memcpy(&h, raw, sizeof h);
    if (memcmp(h.magic, SESSION_ART_MAGIC, 7) != 0 || h.version != SESSION_ART_VERSION
        || h.payload_size > rawlen - sizeof h
        || h.payload_size != rawlen - sizeof h) {
        free(raw);
        return AN_ERR_FORMAT;
    }
    h.artifact_id[sizeof h.artifact_id - 1] = 0;
    h.binary_id[sizeof h.binary_id - 1] = 0;
    h.kind_name[sizeof h.kind_name - 1] = 0;
    h.label[sizeof h.label - 1] = 0;
    h.path[sizeof h.path - 1] = 0;
    const uint8_t *payload = raw + sizeof h;
    size_t plen = (size_t)h.payload_size;
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "artifact_id", &f);
    buf_json_cstr(out, h.artifact_id, strlen(h.artifact_id));
    buf_key(out, "binary_id", &f);
    buf_json_cstr(out, h.binary_id, strlen(h.binary_id));
    buf_key(out, "kind", &f);
    buf_json_cstr(out, h.kind_name, strlen(h.kind_name));
    if (h.label[0]) {
        buf_key(out, "label", &f);
        buf_json_cstr(out, h.label, strlen(h.label));
    }
    if (h.path[0]) {
        buf_key(out, "path", &f);
        buf_json_cstr(out, h.path, strlen(h.path));
    }
    buf_hex_field(out, "va", h.va, &f);
    buf_dec_field(out, "created", h.created, &f);
    buf_dec_field(out, "payload_size", h.payload_size, &f);
    if (decomp_only) {
        if (plen && payload[0] == '{') {
            buf_lit(out, ",\"decompilation\":");
            buf_put(out, payload, plen);
        } else {
            buf_lit(out, ",\"decompilation\":");
            buf_json_str(out, payload, plen);
        }
    } else {
        if (plen && (payload[0] == '{' || payload[0] == '[')) {
            buf_lit(out, ",\"content_is_json\":true,\"data\":");
            buf_put(out, payload, plen);
        } else {
            buf_lit(out, ",\"content_is_json\":false,\"content\":");
            buf_json_str(out, payload, plen);
        }
    }
    buf_ch(out, '}');
    free(raw);
    return AN_OK;
}

/* ------------------------------------------------------------------ */
/* Coverage / unexplored bytes                                        */

typedef struct {
    uint64_t start;
    uint64_t end;
    uint8_t reason;
} SessionGap;

typedef struct {
    uint64_t exec_bytes;
    uint64_t function_bytes;
    uint64_t covered_bytes;
    uint64_t unexplored_bytes;
    uint64_t nonpadding_bytes;
    uint64_t gap_count;
    int gaps_truncated;
    SessionGap *gaps;
    size_t ngaps;
    size_t gap_cap;
} SessionCoverage;

enum {
    GAP_REASON_UNKNOWN = 0,
    GAP_REASON_ZERO_PADDING = 1,
    GAP_REASON_ALIGNMENT_PADDING = 2,
    GAP_REASON_UNEXPLORED = 3,
};

static const char *session_gap_reason_name(uint8_t r)
{
    switch (r) {
    case GAP_REASON_ZERO_PADDING: return "zero_padding";
    case GAP_REASON_ALIGNMENT_PADDING: return "alignment_padding";
    case GAP_REASON_UNEXPLORED: return "unexplored_code";
    default: return "unknown";
    }
}

static uint8_t session_classify_gap(uint64_t start, uint64_t end)
{
    uint64_t len = end > start ? end - start : 0;
    if (!len) return GAP_REASON_UNKNOWN;
    uint64_t off = 0, span = 0;
    if (lookup_va_kind(start, &off, &span) != AN_OK) {
        /* no file bytes accessible; fall through as unknown */
        return GAP_REASON_UNKNOWN;
    }
    uint64_t check = len < 256 ? len : 256;
    if (span < check) check = span;
    int all_zero = 1;
    for (uint64_t i = 0; i < check; ++i)
        if (G.map[off + i] != 0) { all_zero = 0; break; }
    if (all_zero) return GAP_REASON_ZERO_PADDING;
    if (bytes_are_padding(start, check) || bytes_are_nop_padding(start, check))
        return GAP_REASON_ALIGNMENT_PADDING;
    return GAP_REASON_UNEXPLORED;
}

static int session_cov_add_gap(SessionCoverage *cov, uint64_t start, uint64_t end)
{
    if (end <= start) return 0;
    cov->gap_count++;
    cov->unexplored_bytes += end - start;
    uint8_t reason = session_classify_gap(start, end);
    if (reason == GAP_REASON_UNEXPLORED)
        cov->nonpadding_bytes += end - start;
    if (cov->ngaps < cov->gap_cap) {
        cov->gaps[cov->ngaps].start = start;
        cov->gaps[cov->ngaps].end = end;
        cov->gaps[cov->ngaps].reason = reason;
        cov->ngaps++;
    } else {
        cov->gaps_truncated = 1;
    }
    return 0;
}

typedef struct {
    uint64_t start;
    uint64_t end;
    const char *name;
    size_t name_len;
} SessionExecRange;

static int session_exec_range_cmp(const void *a, const void *b)
{
    const SessionExecRange *x = a, *y = b;
    if (x->start < y->start) return -1;
    if (x->start > y->start) return 1;
    return 0;
}

static void session_coverage_collect(SessionCoverage *cov, size_t gap_cap)
{
    memset(cov, 0, sizeof *cov);
    if (gap_cap) {
        cov->gaps = calloc(gap_cap, sizeof *cov->gaps);
        if (cov->gaps) cov->gap_cap = gap_cap;
    }
    load_sections();
    if (!G.sec_valid || !G.secs || !G.shnum)
        return;
    SessionExecRange ranges[64];
    size_t nr = 0;
    for (size_t i = 0; i < G.shnum && nr < 64; ++i) {
        const RexSec *s = &G.secs[i];
        if (!(s->flags & 4) || !(s->flags & 2) || s->type == 8 || s->size == 0)
            continue;
        ranges[nr].start = s->addr;
        ranges[nr].end = s->addr <= UINT64_MAX - s->size ? s->addr + s->size : UINT64_MAX;
        ranges[nr].name = (const char *)s->name;
        ranges[nr].name_len = s->name_len;
        nr++;
        cov->exec_bytes += s->size;
    }
    if (!nr) return;
    if (nr > 1) qsort(ranges, nr, sizeof *ranges, session_exec_range_cmp);
    for (size_t ri = 0; ri < nr; ++ri) {
        uint64_t rs = ranges[ri].start, re = ranges[ri].end;
        uint64_t cursor = rs;
        /* find first function that could overlap this range */
        size_t lo = 0, hi = G.nfuncs;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            const RexFunc *f = &G.funcs[mid];
            uint64_t fe = f->end > f->addr ? f->end : 0;
            if (fe && fe <= rs) lo = mid + 1;
            else if (!fe && f->addr < rs) lo = mid + 1;
            else hi = mid;
        }
        for (size_t i = lo; i < G.nfuncs; ++i) {
            const RexFunc *f = &G.funcs[i];
            if (f->addr >= re)
                break;
            uint64_t fs = f->addr;
            uint64_t fe = f->end;
            if (fe <= fs) {
                /* unknown bounds: only treat the start byte as covered if in range */
                fe = fs + 1;
            }
            if (fe <= rs || fs >= re)
                continue;
            if (fs < rs) fs = rs;
            if (fe > re) fe = re;
            if (fs > cursor)
                session_cov_add_gap(cov, cursor, fs);
            if (fe > cursor) {
                if (cursor < fs) cov->covered_bytes += fe - fs;
                else cov->covered_bytes += fe - cursor;
                cursor = fe;
            }
            if (cursor >= re) break;
        }
        if (cursor < re)
            session_cov_add_gap(cov, cursor, re);
    }
    cov->function_bytes = cov->covered_bytes;
}

static void session_coverage_free(SessionCoverage *cov)
{
    free(cov->gaps);
    memset(cov, 0, sizeof *cov);
}

static void session_emit_coverage_summary(Buf *out, int *first,
                                          const SessionCoverage *cov,
                                          const AnalyzeStats *st)
{
    uint64_t nonpadding = cov->nonpadding_bytes;
    int partial = g_timed_out || (st && (st->scan_limited || st->discovery_limited
                                         || st->decoder_error || st->indirect_calls > 0))
                  || cov->unexplored_bytes > 0 || cov->gaps_truncated;
    if (partial) session_set_partial(nonpadding > 0 || st ? 850u : 700u);
    buf_key(out, "coverage", first);
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_hex_field(out, "exec_bytes", cov->exec_bytes, &f);
    buf_hex_field(out, "function_bytes", cov->function_bytes, &f);
    buf_hex_field(out, "covered_bytes", cov->covered_bytes, &f);
    buf_hex_field(out, "unexplored_bytes", cov->unexplored_bytes, &f);
    buf_hex_field(out, "unexplored_nonpadding_bytes", cov->nonpadding_bytes, &f);
    buf_dec_field(out, "unexplored_ranges_count", cov->gap_count, &f);
    buf_bool_field(out, "ranges_truncated", cov->gaps_truncated, &f);
    buf_bool_field(out, "partial", partial, &f);
    buf_ch(out, '}');
    buf_key(out, "unexplored_ranges", first);
    buf_ch(out, '[');
    size_t emit = cov->ngaps < 64 ? cov->ngaps : 64;
    for (size_t i = 0; i < emit; ++i) {
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int gf = 1;
        buf_hex_field(out, "start", cov->gaps[i].start, &gf);
        buf_hex_field(out, "end", cov->gaps[i].end, &gf);
        buf_hex_field(out, "size", cov->gaps[i].end - cov->gaps[i].start, &gf);
        buf_key(out, "reason", &gf);
        const char *rn = session_gap_reason_name(cov->gaps[i].reason);
        buf_json_cstr(out, rn, strlen(rn));
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_dec_field(out, "unexplored_ranges_emitted", emit, first);
    buf_hex_field(out, "unexplored_bytes", cov->unexplored_bytes, first);
    buf_dec_field(out, "unexplored_ranges_count", cov->gap_count, first);
    /* partial reasons vocabulary, matching zword-style {reason, at, ...} */
    buf_key(out, "partial_reasons", first);
    buf_ch(out, '[');
    int pf = 1;
    if (g_timed_out) {
        if (!pf) buf_ch(out, ',');
        pf = 0;
        buf_lit(out, "{\"reason\":\"analysis timed out\",\"at\":\"analysis\",\"detail\":\"timeout_ms deadline reached\"}");
    }
    if (st && st->scan_limited) {
        if (!pf) buf_ch(out, ',');
        pf = 0;
        buf_lit(out, "{\"reason\":\"linear scan budget reached\",\"at\":\"exec_sections\",\"detail\":\"scan_limit\"}");
    }
    if (st && st->discovery_limited) {
        if (!pf) buf_ch(out, ',');
        pf = 0;
        buf_lit(out, "{\"reason\":\"function discovery budget reached\",\"at\":\"analysis\",\"detail\":\"discovery_limit\"}");
    }
    if (st && st->decoder_error) {
        if (!pf) buf_ch(out, ',');
        pf = 0;
        buf_lit(out, "{\"reason\":\"decoder stopped on invalid bytes\",\"at\":\"exec_sections\",\"detail\":\"decoder_error\"}");
    }
    if (st && st->indirect_calls > 0) {
        if (!pf) buf_ch(out, ',');
        pf = 0;
        buf_lit(out, "{\"reason\":\"indirect calls have unresolved targets\",\"at\":\"analysis\",\"count\":");
        buf_dec(out, st->indirect_calls);
        buf_lit(out, ",\"detail\":\"indirect_calls\"}");
    }
    if (cov->nonpadding_bytes > 0) {
        if (!pf) buf_ch(out, ',');
        pf = 0;
        buf_lit(out, "{\"reason\":\"executable bytes are not covered by a discovered function\",\"at\":\"exec_sections\",\"bytes\":");
        buf_hex_str(out, cov->nonpadding_bytes);
        buf_lit(out, ",\"detail\":\"unexplored_code\"}");
    }
    if (cov->unexplored_bytes > 0) {
        if (!pf) buf_ch(out, ',');
        pf = 0;
        buf_lit(out, "{\"reason\":\"unexplored executable ranges\",\"at\":\"exec_sections\",\"bytes\":");
        buf_hex_str(out, cov->unexplored_bytes);
        buf_lit(out, ",\"ranges\":");
        buf_dec(out, cov->gap_count);
        buf_lit(out, ",\"detail\":\"unexplored_ranges\"}");
    }
    if (st && st->indirect_calls == 0 && !g_timed_out && !st->scan_limited
        && !st->discovery_limited && !st->decoder_error && cov->nonpadding_bytes == 0) {
        /* if only padding gaps remain, keep partial_reasons empty unless bytes */
        if (cov->unexplored_bytes > 0) {
            /* already emitted range reason above */
        } else {
            buf_lit(out, "{\"reason\":\"all executable bytes decoded\",\"at\":\"analysis\",\"detail\":\"complete\"}");
            pf = 0;
        }
    }
    buf_ch(out, ']');
    const char *dstatus = partial ? "partial" : "complete";
    buf_key(out, "discovery_status", first);
    buf_json_cstr(out, dstatus, strlen(dstatus));
}

static int emit_coverage_query(Buf *out, uint64_t cursor, uint64_t limit)
{
    if (limit == 0 || limit > 4096) return AN_ERR_ARGS;
    ensure_functions_expanded();
    SessionCoverage cov;
    session_coverage_collect(&cov, 65536);
    if (cursor > cov.gap_count) {
        session_coverage_free(&cov);
        return AN_ERR_CURSOR;
    }
    uint64_t end = cursor + limit;
    if (end < cursor || end > cov.gap_count) end = cov.gap_count;
    if (cursor < cov.ngaps && end <= cov.ngaps) {
        buf_ch(out, '{');
        int f = 1;
        buf_dec_field(out, "schema_version", 1, &f);
        buf_hex_field(out, "exec_bytes", cov.exec_bytes, &f);
        buf_hex_field(out, "covered_bytes", cov.covered_bytes, &f);
        buf_hex_field(out, "unexplored_bytes", cov.unexplored_bytes, &f);
        buf_hex_field(out, "unexplored_nonpadding_bytes", cov.nonpadding_bytes, &f);
        buf_dec_field(out, "unexplored_ranges_count", cov.gap_count, &f);
        buf_bool_field(out, "ranges_truncated", cov.gaps_truncated, &f);
        buf_bool_field(out, "partial", cov.nonpadding_bytes > 0 || cov.gaps_truncated, &f);
        if (cov.nonpadding_bytes > 0 || cov.gaps_truncated)
            session_set_partial(850);
        buf_dec_field(out, "cursor", cursor, &f);
        buf_lit(out, ",\"items\":[");
        if (cursor >= cov.ngaps && end > cov.ngaps && cov.gaps_truncated) {
            /* A truncated in-memory gap table cannot serve the requested page. */
            buf_ch(out, ']');
            buf_key(out, "stop_reason", &f);
            buf_lit(out, "\"truncated\"");
            buf_dec_field(out, "next_cursor", cursor, &f);
            buf_lit(out, ",\"note\":\"gap table limited to 65536 ranges; use analyze summary\"");
            buf_ch(out, '}');
            session_coverage_free(&cov);
            return AN_OK;
        }
        for (uint64_t i = cursor; i < end; ++i) {
            if (i > cursor) buf_ch(out, ',');
            buf_ch(out, '{');
            int gf = 1;
            buf_dec_field(out, "index", i, &gf);
            buf_hex_field(out, "start", cov.gaps[i].start, &gf);
            buf_hex_field(out, "end", cov.gaps[i].end, &gf);
            buf_hex_field(out, "size", cov.gaps[i].end - cov.gaps[i].start, &gf);
            buf_key(out, "reason", &gf);
            const char *rn = session_gap_reason_name(cov.gaps[i].reason);
            buf_json_cstr(out, rn, strlen(rn));
            buf_ch(out, '}');
        }
        buf_ch(out, ']');
        buf_key(out, "stop_reason", &f);
        buf_json_cstr(out, end < cov.gap_count ? "page_limit" : "end",
                      end < cov.gap_count ? 10 : 3);
        if (end < cov.gap_count) {
            buf_key(out, "next_cursor", &f);
            buf_hex_str(out, end);
            buf_lit(out, ",\"next_call\":{\"tool\":\"coverage_gaps\",\"arguments\":{\"cursor\":\"");
            buf_hex(out, end);
            buf_lit(out, "\"}}");
        }
        buf_ch(out, '}');
    } else {
        buf_ch(out, '{');
        int f = 1;
        buf_dec_field(out, "schema_version", 1, &f);
        buf_hex_field(out, "exec_bytes", cov.exec_bytes, &f);
        buf_hex_field(out, "covered_bytes", cov.covered_bytes, &f);
        buf_hex_field(out, "unexplored_bytes", cov.unexplored_bytes, &f);
        buf_hex_field(out, "unexplored_nonpadding_bytes", cov.nonpadding_bytes, &f);
        buf_dec_field(out, "unexplored_ranges_count", cov.gap_count, &f);
        buf_lit(out, ",\"items\":[],\"stop_reason\":\"end\"");
        buf_ch(out, '}');
    }
    session_coverage_free(&cov);
    return AN_OK;
}

/* ------------------------------------------------------------------ */
/* Resumable background sweep jobs                                    */

#define SESSION_JOB_MAGIC "REXJOB1"
#define SESSION_JOB_VERSION 1u
#define SESSION_JOB_PAGE_SIZE 64u

enum {
    JOB_QUEUED = 0,
    JOB_RUNNING = 1,
    JOB_COMPLETE = 2,
    JOB_FAILED = 3,
    JOB_CANCELED = 4,
};

typedef struct {
    char magic[8];
    uint32_t version;
    uint32_t status;
    uint32_t phase;
    uint32_t partial;
    uint64_t created;
    uint64_t updated;
    char job_id[96];
    char binary_id[65];
    char path[4096];
    uint64_t bytes_total;
    uint64_t bytes_done;
    uint64_t functions_total;
    uint64_t functions_done;
    uint64_t pages_ready;
    uint64_t instructions;
    uint64_t exec_bytes;
    uint64_t decoded_bytes;
    uint64_t unexplored_bytes;
    uint64_t unexplored_count;
    char message[256];
} SessionJob;

static const char *session_job_status_name(uint32_t status)
{
    switch (status) {
    case JOB_QUEUED: return "queued";
    case JOB_RUNNING: return "running";
    case JOB_COMPLETE: return "complete";
    case JOB_FAILED: return "failed";
    case JOB_CANCELED: return "canceled";
    default: return "unknown";
    }
}

static int session_job_dir(char *out, size_t cap, int create)
{
    return session_subdir(out, cap, "jobs", create);
}

static int session_job_path(char *out, size_t cap, const char *id, int kind)
{
    /* kind: 0 = state, 1 = cancel marker */
    if (!session_valid_id((const uint8_t *)id, strlen(id))) return 0;
    char dir[3072];
    if (!session_job_dir(dir, sizeof dir, 1))
        return 0;
    if (kind == 1)
        snprintf(out, cap, "%s/job-%s.cancel", dir, id);
    else
        snprintf(out, cap, "%s/job-%s.bin", dir, id);
    return 1;
}

static int session_job_page_path(char *out, size_t cap, const char *id, uint64_t page)
{
    char dir[3072];
    if (!session_job_dir(dir, sizeof dir, 0)) return 0;
    snprintf(out, cap, "%s/job-%s-p%06llu.json", dir, id, (unsigned long long)page);
    return 1;
}

static int session_job_save(const SessionJob *job)
{
    char path[4096];
    if (!session_job_path(path, sizeof path, job->job_id, 0)) return 0;
    return session_write_atomic(path, job, sizeof *job);
}

static int session_job_load(const char *id, SessionJob *job)
{
    if (!session_valid_id((const uint8_t *)id, strlen(id))) return 0;
    char path[4096];
    if (!session_job_path(path, sizeof path, id, 0)) return 0;
    uint8_t *raw = NULL;
    size_t len = 0;
    if (!session_read_file_bounded(path, sizeof(SessionJob), &raw, &len)
        || len != sizeof(SessionJob)) {
        free(raw);
        return 0;
    }
    memcpy(job, raw, sizeof *job);
    free(raw);
    if (memcmp(job->magic, SESSION_JOB_MAGIC, 7) != 0
        || job->version != SESSION_JOB_VERSION)
        return 0;
    job->job_id[sizeof job->job_id - 1] = 0;
    job->binary_id[sizeof job->binary_id - 1] = 0;
    job->path[sizeof job->path - 1] = 0;
    job->message[sizeof job->message - 1] = 0;
    return 1;
}

static int session_job_canceled(const char *id)
{
    char path[4096];
    if (!session_job_path(path, sizeof path, id, 1)) return 0;
    return access(path, F_OK) == 0;
}

static int session_emit_next_call(Buf *out, const char *tool, const char *job_id,
                                  int has_cursor, uint64_t cursor)
{
    buf_lit(out, "{\"tool\":");
    buf_json_cstr(out, tool, strlen(tool));
    buf_lit(out, ",\"arguments\":{\"job_id\":");
    buf_json_cstr(out, job_id, strlen(job_id));
    if (has_cursor) {
        buf_lit(out, ",\"cursor\":");
        buf_hex_str(out, cursor);
    }
    buf_lit(out, "}}");
    return 0;
}

static void session_job_progress_json(Buf *out, const SessionJob *job, int *first)
{
    buf_key(out, "progress", first);
    buf_ch(out, '{');
    int f = 1;
    buf_key(out, "status", &f);
    const char *s = session_job_status_name(job->status);
    buf_json_cstr(out, s, strlen(s));
    buf_dec_field(out, "phase", job->phase, &f);
    buf_hex_field(out, "bytes_total", job->bytes_total, &f);
    buf_hex_field(out, "bytes_done", job->bytes_done, &f);
    buf_dec_field(out, "functions_total", job->functions_total, &f);
    buf_dec_field(out, "functions_done", job->functions_done, &f);
    buf_dec_field(out, "pages_ready", job->pages_ready, &f);
    buf_dec_field(out, "instructions", job->instructions, &f);
    buf_hex_field(out, "exec_bytes", job->exec_bytes, &f);
    buf_hex_field(out, "decoded_bytes", job->decoded_bytes, &f);
    buf_hex_field(out, "unexplored_bytes", job->unexplored_bytes, &f);
    buf_dec_field(out, "unexplored_ranges_count", job->unexplored_count, &f);
    unsigned pct = 0;
    if (job->status == JOB_COMPLETE) pct = 100;
    else if (job->bytes_total > 0 && job->bytes_done <= job->bytes_total)
        pct = (unsigned)((job->bytes_done * 100ull) / job->bytes_total);
    buf_dec_field(out, "percent", pct, &f);
    buf_ch(out, '}');
    if (job->message[0]) {
        buf_key(out, "message", first);
        buf_json_cstr(out, job->message, strlen(job->message));
    }
}

static uint64_t session_count_page_items(const uint8_t *raw, size_t len)
{
    uint64_t count = 0;
    int depth = 0, instr = 0, esc = 0;
    for (size_t i = 0; i < len; ++i) {
        uint8_t c = raw[i];
        if (instr) {
            if (esc) esc = 0;
            else if (c == '\\') esc = 1;
            else if (c == '"') instr = 0;
            continue;
        }
        if (c == '"') { instr = 1; continue; }
        if (c == '{') {
            if (depth == 1) count++;
            depth++;
        } else if (c == '}') {
            if (depth > 0) depth--;
        } else if (c == '[') {
            depth++;
        } else if (c == ']') {
            if (depth > 0) depth--;
        }
    }
    return count;
}

static int session_write_job_page(const SessionJob *job, uint64_t page,
                                  size_t start, size_t end)
{
    Buf pb = {0};
    buf_ch(&pb, '[');
    for (size_t i = start; i < end; ++i) {
        const RexFunc *f = &G.funcs[i];
        if (i > start) buf_ch(&pb, ',');
        buf_ch(&pb, '{');
        int ff = 1;
        buf_dec_field(&pb, "index", i, &ff);
        buf_hex_field(&pb, "addr", f->addr, &ff);
        if (f->end >= f->addr && f->end != f->addr) {
            buf_hex_field(&pb, "end", f->end, &ff);
            buf_hex_field(&pb, "size", f->end - f->addr, &ff);
        }
        buf_key(&pb, "name", &ff);
        emit_func_name(&pb, f);
        buf_bool_field(&pb, "symbol", f->name != NULL && f->name_len > 0, &ff);
        emit_sources(&pb, f->source, &ff);
        if (f->sym_type) buf_dec_field(&pb, "symbol_type", f->sym_type, &ff);
        buf_ch(&pb, '}');
    }
    buf_ch(&pb, ']');
    char path[4096];
    int ok = !pb.failed && session_job_page_path(path, sizeof path, job->job_id, page)
             && session_write_atomic(path, pb.data, pb.len);
    free(pb.data);
    return ok;
}

static void session_emit_job_response(Buf *out, const SessionJob *job,
                                      int include_next_status)
{
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "job_id", &f);
    buf_json_cstr(out, job->job_id, strlen(job->job_id));
    buf_key(out, "binary_id", &f);
    buf_json_cstr(out, job->binary_id, strlen(job->binary_id));
    if (job->path[0]) {
        buf_key(out, "path", &f);
        buf_json_cstr(out, job->path, strlen(job->path));
    }
    buf_key(out, "status", &f);
    const char *s = session_job_status_name(job->status);
    buf_json_cstr(out, s, strlen(s));
    buf_bool_field(out, "partial", job->partial || job->status == JOB_RUNNING || job->status == JOB_CANCELED, &f);
    if ((job->partial || job->status == JOB_RUNNING || job->status == JOB_CANCELED) && job->status != JOB_COMPLETE)
        session_set_partial(750);
    buf_dec_field(out, "total_pages", job->pages_ready, &f);
    buf_dec_field(out, "total_functions", job->functions_total, &f);
    session_job_progress_json(out, job, &f);
    buf_key(out, "partial_reasons", &f);
    buf_ch(out, '[');
    int prf = 1;
    if (job->status == JOB_RUNNING || job->status == JOB_QUEUED) {
        buf_lit(out, "{\"reason\":\"sweep job is still running\",\"at\":\"job\",\"detail\":\"pending\"}");
        prf = 0;
    } else if (job->status == JOB_CANCELED) {
        buf_lit(out, "{\"reason\":\"sweep job was canceled\",\"at\":\"job\",\"detail\":\"canceled\"}");
        prf = 0;
    }
    if (job->unexplored_bytes > 0) {
        if (!prf) buf_ch(out, ',');
        prf = 0;
        buf_lit(out, "{\"reason\":\"unexplored executable ranges\",\"at\":\"exec_sections\",\"bytes\":");
        buf_hex_str(out, job->unexplored_bytes);
        buf_lit(out, ",\"ranges\":");
        buf_dec(out, job->unexplored_count);
        buf_lit(out, ",\"detail\":\"unexplored_ranges\"}");
    }
    if (job->status == JOB_FAILED && job->message[0]) {
        if (!prf) buf_ch(out, ',');
        prf = 0;
        buf_lit(out, "{\"reason\":\"sweep job failed\",\"at\":\"job\",\"detail\":");
        buf_json_cstr(out, job->message, strlen(job->message));
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    if (include_next_status && job->status != JOB_COMPLETE && job->status != JOB_FAILED
        && job->status != JOB_CANCELED) {
        buf_key(out, "next_call", &f);
        session_emit_next_call(out, "sweep_job_status", job->job_id, 0, 0);
    }
    if (job->pages_ready > 0) {
        buf_key(out, "next_call_page", &f);
        session_emit_next_call(out, "read_sweep_page", job->job_id, 1, 0);
    }
    buf_ch(out, '}');
}

static void session_job_worker(const SessionJob *start)
{
    SessionJob job = *start;
    char cancel_path[4096];
    session_job_path(cancel_path, sizeof cancel_path, job.job_id, 1);
    job.status = JOB_RUNNING;
    job.phase = 1;
    job.updated = (uint64_t)time(NULL);
    session_job_save(&job);
    Buf analysis = {0};
    const uint8_t *path_bytes = (const uint8_t *)job.path;
    int rc = analysis_open(path_bytes, strlen(job.path));
    if (rc == AN_OK)
        rc = emit_analyze_query(&analysis);
    free(analysis.data);
    if (session_job_canceled(job.job_id)) {
        job.status = JOB_CANCELED;
        job.message[0] = 0;
        snprintf(job.message, sizeof job.message, "canceled");
        job.updated = (uint64_t)time(NULL);
        session_job_save(&job);
        return;
    }
    if (rc != AN_OK) {
        job.status = JOB_FAILED;
        snprintf(job.message, sizeof job.message, "analysis failed");
        job.updated = (uint64_t)time(NULL);
        session_job_save(&job);
        return;
    }
    AnalyzeStats st;
    memset(&st, 0, sizeof st);
    if (!func_cache_try_load(&st)) {
        ensure_funcs_loaded();
    }
    SessionCoverage cov;
    session_coverage_collect(&cov, 0);
    job.functions_total = G.nfuncs;
    job.bytes_total = st.exec_bytes ? st.exec_bytes : cov.exec_bytes;
    job.bytes_done = st.decoded_bytes;
    job.instructions = st.instructions;
    job.exec_bytes = cov.exec_bytes;
    job.decoded_bytes = st.decoded_bytes;
    job.unexplored_bytes = cov.unexplored_bytes;
    job.unexplored_count = cov.gap_count;
    job.partial = cov.nonpadding_bytes > 0 || st.indirect_calls > 0
                  || st.scan_limited || st.decoder_error || st.discovery_limited;
    job.phase = 2;
    job.updated = (uint64_t)time(NULL);
    session_job_save(&job);
    size_t total_pages = (G.nfuncs + SESSION_JOB_PAGE_SIZE - 1) / SESSION_JOB_PAGE_SIZE;
    for (size_t page = 0; page < total_pages; ++page) {
        if (session_job_canceled(job.job_id)) {
            job.status = JOB_CANCELED;
            snprintf(job.message, sizeof job.message, "canceled");
            job.updated = (uint64_t)time(NULL);
            session_job_save(&job);
            session_coverage_free(&cov);
            return;
        }
        size_t start_i = page * SESSION_JOB_PAGE_SIZE;
        size_t end_i = start_i + SESSION_JOB_PAGE_SIZE;
        if (end_i > G.nfuncs) end_i = G.nfuncs;
        if (!session_write_job_page(&job, (uint64_t)page, start_i, end_i)) {
            job.status = JOB_FAILED;
            snprintf(job.message, sizeof job.message, "page write failed");
            job.updated = (uint64_t)time(NULL);
            session_job_save(&job);
            session_coverage_free(&cov);
            return;
        }
        job.pages_ready = (uint64_t)page + 1;
        job.functions_done = end_i;
        job.updated = (uint64_t)time(NULL);
        session_job_save(&job);
    }
    job.status = JOB_COMPLETE;
    job.phase = 3;
    job.functions_done = G.nfuncs;
    job.updated = (uint64_t)time(NULL);
    session_job_save(&job);
    session_coverage_free(&cov);
}

static int emit_sweep_start_query(Buf *out, uint64_t timeout_ms, uint64_t threads)
{
    (void)timeout_ms; (void)threads;
    char binid[65];
    if (!session_binary_id(binid)) return AN_ERR_IO;
    static uint64_t seq;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    seq++;
    char id[96];
    snprintf(id, sizeof id, "sweep-%.12s-%llx%llx", binid,
             (unsigned long long)ts.tv_nsec, (unsigned long long)(seq + (uint64_t)getpid()));
    SessionJob job;
    memset(&job, 0, sizeof job);
    memcpy(job.magic, SESSION_JOB_MAGIC, 7);
    job.version = SESSION_JOB_VERSION;
    job.status = JOB_QUEUED;
    job.phase = 0;
    job.created = (uint64_t)time(NULL);
    job.updated = job.created;
    snprintf(job.job_id, sizeof job.job_id, "%s", id);
    snprintf(job.binary_id, sizeof job.binary_id, "%s", binid);
    if (G.path_len < sizeof job.path)
        memcpy(job.path, G.path, G.path_len);
    job.bytes_total = G.size;
    if (!session_job_save(&job)) return AN_ERR_IO;
    char cancel_path[4096];
    if (session_job_path(cancel_path, sizeof cancel_path, id, 1))
        unlink(cancel_path);
    pid_t pid = fork();
    if (pid == 0) {
        /* Double-fork so the worker survives the CLI/MCP request without a
           zombie and cannot hold the caller's stdio descriptors. */
        pid_t p2 = fork();
        if (p2 > 0) _exit(0);
        if (p2 < 0) _exit(1);
        setsid();
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) {
            dup2(dn, 0); dup2(dn, 1); dup2(dn, 2);
            if (dn > 2) close(dn);
        }
        session_job_worker(&job);
        _exit(0);
    }
    if (pid > 0) {
        int wst = 0;
        while (waitpid(pid, &wst, 0) < 0 && errno == EINTR) {}
    } else {
        job.status = JOB_FAILED;
        snprintf(job.message, sizeof job.message, "fork failed");
        job.updated = (uint64_t)time(NULL);
        session_job_save(&job);
    }
    session_emit_job_response(out, &job, 1);
    return AN_OK;
}

static int emit_sweep_status_query(Buf *out, const uint8_t *id, size_t id_len)
{
    if (!session_valid_id(id, id_len)) return AN_ERR_ARGS;
    char ids[98];
    memcpy(ids, id, id_len);
    ids[id_len] = 0;
    SessionJob job;
    if (!session_job_load(ids, &job)) return AN_ERR_NOT_FOUND;
    session_emit_job_response(out, &job, 1);
    return AN_OK;
}

static int emit_sweep_cancel_query(Buf *out, const uint8_t *id, size_t id_len)
{
    if (!session_valid_id(id, id_len)) return AN_ERR_ARGS;
    char ids[98];
    memcpy(ids, id, id_len);
    ids[id_len] = 0;
    SessionJob job;
    if (!session_job_load(ids, &job)) return AN_ERR_NOT_FOUND;
    int already = job.status == JOB_COMPLETE || job.status == JOB_FAILED
                  || job.status == JOB_CANCELED;
    char cpath[4096];
    if (!already && session_job_path(cpath, sizeof cpath, ids, 1)) {
        int fd = open(cpath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd >= 0) close(fd);
    }
    if (!already && job.status == JOB_QUEUED) {
        job.status = JOB_CANCELED;
        snprintf(job.message, sizeof job.message, "canceled");
        job.updated = (uint64_t)time(NULL);
        session_job_save(&job);
    }
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "job_id", &f);
    buf_json_cstr(out, ids, strlen(ids));
    buf_bool_field(out, "cancel_requested", !already, &f);
    buf_key(out, "status", &f);
    const char *s = session_job_status_name(job.status);
    buf_json_cstr(out, s, strlen(s));
    if (already)
        session_set_partial(900);
    buf_ch(out, '}');
    return AN_OK;
}

static int emit_sweep_page_query(Buf *out, const uint8_t *id, size_t id_len,
                                 uint64_t page, uint64_t limit)
{
    if (!session_valid_id(id, id_len)) return AN_ERR_ARGS;
    (void)limit;
    char ids[98];
    memcpy(ids, id, id_len);
    ids[id_len] = 0;
    SessionJob job;
    if (!session_job_load(ids, &job)) return AN_ERR_NOT_FOUND;
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "job_id", &f);
    buf_json_cstr(out, job.job_id, strlen(job.job_id));
    buf_key(out, "binary_id", &f);
    buf_json_cstr(out, job.binary_id, strlen(job.binary_id));
    buf_key(out, "status", &f);
    const char *s = session_job_status_name(job.status);
    buf_json_cstr(out, s, strlen(s));
    buf_dec_field(out, "page", page, &f);
    buf_dec_field(out, "total_pages", job.pages_ready, &f);
    buf_key(out, "items", &f);
    if (page < job.pages_ready) {
        char path[4096];
        uint8_t *raw = NULL;
        size_t rawlen = 0;
        uint64_t items_count = 0;
        if (session_job_page_path(path, sizeof path, ids, page)
            && session_read_file_bounded(path, 64u << 20, &raw, &rawlen)
            && rawlen >= 2 && raw[0] == '[' && raw[rawlen - 1] == ']') {
            buf_put(out, raw, rawlen);
            items_count = session_count_page_items(raw, rawlen);
            free(raw);
        } else {
            free(raw);
            buf_lit(out, "[]");
        }
        uint64_t next = page + 1;
        int has_next = next < job.pages_ready
                       || (job.status == JOB_RUNNING || job.status == JOB_QUEUED);
        buf_dec_field(out, "count", items_count, &f);
        buf_key(out, "stop_reason", &f);
        buf_json_cstr(out, has_next ? "page_limit" : "end", has_next ? 10 : 3);
        if (has_next) {
            buf_key(out, "next_cursor", &f);
            buf_hex_str(out, next);
            buf_key(out, "next_call", &f);
            session_emit_next_call(out, "read_sweep_page", job.job_id, 1, next);
        }
    } else if (job.status == JOB_RUNNING || job.status == JOB_QUEUED) {
        buf_lit(out, "[]");
        buf_dec_field(out, "count", 0, &f);
        buf_key(out, "stop_reason", &f);
        buf_json_cstr(out, "pending", 7);
        buf_dec_field(out, "retry_after_ms", 50, &f);
        buf_key(out, "next_call", &f);
        session_emit_next_call(out, "read_sweep_page", job.job_id, 1, page);
        buf_key(out, "status_call", &f);
        session_emit_next_call(out, "sweep_job_status", job.job_id, 0, 0);
    } else {
        buf_lit(out, "[]");
        buf_dec_field(out, "count", 0, &f);
        buf_key(out, "stop_reason", &f);
        buf_json_cstr(out, "end", 3);
    }
    buf_ch(out, '}');
    return AN_OK;
}

/* ------------------------------------------------------------------ */
/* list_store                                                         */

typedef struct {
    char id[128];
    char kind[32];
    char binary_id[65];
    char path[4096];
    uint64_t size;
    uint64_t created;
    uint64_t va;
    char label[128];
} SessionStoreItem;

static int session_store_item_priority(const SessionStoreItem *it)
{
    if (strcmp(it->kind, "job") == 0) return 0;
    if (strncmp(it->kind, "cache_", 6) == 0) return 2;
    return 1;
}

static int session_store_item_cmp(const void *a, const void *b)
{
    const SessionStoreItem *x = a, *y = b;
    int px = session_store_item_priority(x), py = session_store_item_priority(y);
    if (px != py) return px < py ? -1 : 1;
    int c = strcmp(x->id, y->id);
    if (c) return c;
    return strcmp(x->kind, y->kind);
}

static void session_store_add(SessionStoreItem **arr, size_t *n, size_t *cap,
                              const SessionStoreItem *it)
{
    if (*n >= 2048) return;
    if (*n == *cap) {
        size_t nc = *cap ? *cap * 2 : 32;
        if (nc > 2048) nc = 2048;
        SessionStoreItem *na = realloc(*arr, nc * sizeof *na);
        if (!na) return;
        *arr = na;
        *cap = nc;
    }
    (*arr)[(*n)++] = *it;
}

static int emit_store_query(Buf *out, uint64_t cursor, uint64_t limit,
                            const uint8_t *filter, size_t filter_len)
{
    if (limit == 0 || limit > 512) return AN_ERR_ARGS;
    SessionStoreItem *items = NULL;
    size_t nitems = 0, capitems = 0;
    char base[3072];
    graph_cache_dir(base, sizeof base);
    char adir[3072], jdir[3072];
    snprintf(adir, sizeof adir, "%s/artifacts", base);
    snprintf(jdir, sizeof jdir, "%s/jobs", base);
    DIR *d = opendir(adir);
    if (d) {
        struct dirent *de;
        size_t scanned = 0;
        while ((de = readdir(d)) != NULL && scanned < 4096) {
            if (strstr(de->d_name, ".tmp") != NULL) continue;
            size_t nl = strlen(de->d_name);
            if (nl < 5 || strcmp(de->d_name + nl - 4, ".art") != 0) continue;
            scanned++;
            char full[4096];
            snprintf(full, sizeof full, "%s/%s", adir, de->d_name);
            uint8_t *raw = NULL;
            size_t rawlen = 0;
            if (!session_read_file_bounded(full, 1u << 20, &raw, &rawlen)
                || rawlen < sizeof(SessionArtifactHdr)) {
                free(raw);
                continue;
            }
            SessionArtifactHdr h;
            memcpy(&h, raw, sizeof h);
            free(raw);
            if (memcmp(h.magic, SESSION_ART_MAGIC, 7) != 0) continue;
            h.artifact_id[sizeof h.artifact_id - 1] = 0;
            h.binary_id[sizeof h.binary_id - 1] = 0;
            h.kind_name[sizeof h.kind_name - 1] = 0;
            h.path[sizeof h.path - 1] = 0;
            h.label[sizeof h.label - 1] = 0;
            if (filter_len) {
                if (!memmem(h.artifact_id, strlen(h.artifact_id), filter, filter_len)
                    && !memmem(h.kind_name, strlen(h.kind_name), filter, filter_len)
                    && !memmem(h.label, strlen(h.label), filter, filter_len))
                    continue;
            }
            SessionStoreItem it;
            memset(&it, 0, sizeof it);
            snprintf(it.id, sizeof it.id, "%s", h.artifact_id);
            snprintf(it.kind, sizeof it.kind, "%s", h.kind_name);
            snprintf(it.binary_id, sizeof it.binary_id, "%s", h.binary_id);
            snprintf(it.path, sizeof it.path, "%s", h.path);
            snprintf(it.label, sizeof it.label, "%s", h.label);
            it.size = h.payload_size;
            it.created = h.created;
            it.va = h.va;
            session_store_add(&items, &nitems, &capitems, &it);
        }
        closedir(d);
    }
    d = opendir(jdir);
    if (d) {
        struct dirent *de;
        size_t scanned = 0;
        while ((de = readdir(d)) != NULL && scanned < 4096) {
            if (strstr(de->d_name, ".tmp") != NULL) continue;
            if (strncmp(de->d_name, "job-", 4) != 0) continue;
            size_t nl = strlen(de->d_name);
            if (nl < 9 || strcmp(de->d_name + nl - 4, ".bin") != 0) continue;
            scanned++;
            char id[96];
            size_t il = nl - 4 - 4;
            if (il >= sizeof id) continue;
            memcpy(id, de->d_name + 4, il);
            id[il] = 0;
            SessionJob job;
            if (!session_job_load(id, &job)) continue;
            if (filter_len && !memmem(job.job_id, strlen(job.job_id), filter, filter_len)
                && !memmem(job.path, strlen(job.path), filter, filter_len))
                continue;
            SessionStoreItem it;
            memset(&it, 0, sizeof it);
            snprintf(it.id, sizeof it.id, "%s", job.job_id);
            snprintf(it.kind, sizeof it.kind, "job");
            snprintf(it.binary_id, sizeof it.binary_id, "%s", job.binary_id);
            snprintf(it.path, sizeof it.path, "%s", job.path);
            snprintf(it.label, sizeof it.label, "%s", session_job_status_name(job.status));
            it.size = sizeof job;
            it.created = job.created;
            session_store_add(&items, &nitems, &capitems, &it);
        }
        closedir(d);
    }
    d = opendir(base);
    if (d) {
        struct dirent *de;
        size_t scanned = 0;
        while ((de = readdir(d)) != NULL && scanned < 4096) {
            if (strstr(de->d_name, ".tmp") != NULL) continue;
            const char *kind = NULL;
            if (strncmp(de->d_name, "index-", 6) == 0) kind = "cache_graph";
            else if (strncmp(de->d_name, "funcs-", 6) == 0) kind = "cache_functions";
            else if (strncmp(de->d_name, "notes-", 6) == 0) kind = "cache_annotations";
            if (!kind) continue;
            scanned++;
            char full[4096];
            snprintf(full, sizeof full, "%s/%s", base, de->d_name);
            struct stat st;
            if (stat(full, &st) != 0 || !S_ISREG(st.st_mode)) continue;
            if (filter_len && !memmem(de->d_name, strlen(de->d_name), filter, filter_len))
                continue;
            SessionStoreItem it;
            memset(&it, 0, sizeof it);
            snprintf(it.id, sizeof it.id, "cache-%s-%.12s", kind + 6, de->d_name);
            snprintf(it.kind, sizeof it.kind, "%s", kind);
            snprintf(it.path, sizeof it.path, "%s", full);
            snprintf(it.label, sizeof it.label, "%s", de->d_name);
            it.size = (uint64_t)st.st_size;
            it.created = (uint64_t)st.st_mtime;
            session_store_add(&items, &nitems, &capitems, &it);
        }
        closedir(d);
    }
    if (nitems > 1)
        qsort(items, nitems, sizeof *items, session_store_item_cmp);
    uint64_t total = nitems;
    uint64_t start = cursor < total ? cursor : total;
    uint64_t end = start + limit;
    if (end > total) end = total;
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "dir", &f);
    buf_json_cstr(out, base, strlen(base));
    buf_dec_field(out, "count", total, &f);
    buf_lit(out, ",\"items\":[");
    for (uint64_t i = start; i < end; ++i) {
        if (i > start) buf_ch(out, ',');
        const SessionStoreItem *it = &items[i];
        buf_ch(out, '{');
        int sf = 1;
        buf_key(out, "id", &sf);
        buf_json_cstr(out, it->id, strlen(it->id));
        buf_key(out, "kind", &sf);
        buf_json_cstr(out, it->kind, strlen(it->kind));
        if (it->binary_id[0]) {
            buf_key(out, "binary_id", &sf);
            buf_json_cstr(out, it->binary_id, strlen(it->binary_id));
        }
        if (it->path[0]) {
            buf_key(out, "path", &sf);
            buf_json_cstr(out, it->path, strlen(it->path));
        }
        if (it->label[0]) {
            buf_key(out, "label", &sf);
            buf_json_cstr(out, it->label, strlen(it->label));
        }
        buf_dec_field(out, "size", it->size, &sf);
        buf_dec_field(out, "created", it->created, &sf);
        if (it->va) buf_hex_field(out, "va", it->va, &sf);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_key(out, "stop_reason", &f);
    buf_json_cstr(out, end < total ? "page_limit" : "end", end < total ? 10 : 3);
    if (end < total) {
        buf_key(out, "next_cursor", &f);
        buf_hex_str(out, end);
        buf_lit(out, ",\"next_call\":{\"tool\":\"list_store\",\"arguments\":{\"cursor\":\"");
        buf_hex(out, end);
        buf_lit(out, "\"}}");
    }
    buf_ch(out, '}');
    free(items);
    return AN_OK;
}


