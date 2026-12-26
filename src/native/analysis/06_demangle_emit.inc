/* Function / CFG / callgraph / references queries                           */

static void emit_func_name(Buf *out, const RexFunc *f)
{
    if (f && f->name && f->name_len > 0) {
        buf_json_str(out, f->name, f->name_len);
        return;
    }
    uint64_t addr = f ? f->addr : 0;
    uint64_t v = addr;
    char tmp[32];
    int n = 0;
    tmp[n++] = 's'; tmp[n++] = 'u'; tmp[n++] = 'b'; tmp[n++] = '_';
    char digits[20];
    int dn = 0;
    do {
        digits[dn++] = "0123456789abcdef"[v & 15];
        v >>= 4;
    } while (v);
    while (dn > 0 && n < (int)sizeof tmp - 1)
        tmp[n++] = digits[--dn];
    buf_ch(out, '"');
    buf_put(out, tmp, (size_t)n);
    buf_ch(out, '"');
}

typedef struct {
    const uint8_t *s;
    size_t len;
    size_t pos;
    Buf *out;
    char subs[64][256];
    int nsubs;
    int failed;
} DemCtx;

static void dem_put(DemCtx *d, const char *s, size_t n)
{
    buf_put(d->out, (const uint8_t *)s, n);
}

static void dem_lit(DemCtx *d, const char *s)
{
    dem_put(d, s, strlen(s));
}

static int dem_peek(DemCtx *d)
{
    return d->pos < d->len ? d->s[d->pos] : 0;
}

static int dem_starts(DemCtx *d, const char *lit)
{
    size_t n = strlen(lit);
    return d->pos + n <= d->len && memcmp(d->s + d->pos, lit, n) == 0;
}

static void dem_add_sub(DemCtx *d, const char *s, size_t n)
{
    if (d->nsubs >= 64 || n == 0 || n >= sizeof d->subs[0])
        return;
    memcpy(d->subs[d->nsubs], s, n);
    d->subs[d->nsubs][n] = 0;
    d->nsubs++;
}

static void dem_add_sub_buf(DemCtx *d, const Buf *b)
{
    if (d->nsubs >= 64 || b->len == 0 || b->len >= sizeof d->subs[0])
        return;
    memcpy(d->subs[d->nsubs], b->data, b->len);
    d->subs[d->nsubs][b->len] = 0;
    d->nsubs++;
}

static int dem_parse_type(DemCtx *d, int depth);

static const char *dem_operator(const uint8_t *p, size_t n)
{
    static const struct { const char *code; const char *text; } ops[] = {
        {"nw","new"},{"na","new[]"},{"dl","delete"},{"da","delete[]"},
        {"ps","+"},{"ng","-"},{"ad","&"},{"de","*"},{"co","~"},
        {"pl","+"},{"mi","-"},{"ml","*"},{"dv","/"},{"rm","%"},
        {"an","&"},{"or","|"},{"eo","^"},{"aS","="},{"pL","+="},
        {"mI","-="},{"mL","*="},{"dV","/="},{"rM","%="},{"aN","&="},
        {"oR","|="},{"eO","^="},{"ls","<<"},{"rs",">>"},{"lS","<<="},
        {"rS",">>="},{"eq","=="},{"ne","!="},{"lt","<"},{"gt",">"},
        {"le","<="},{"ge",">="},{"ss","<=>"},{"nt","!"},{"aa","&&"},
        {"oo","||"},{"pp","++"},{"mm","--"},{"cm",","},{"pm","->*"},
        {"pt","->"},{"cl","()"},{"ix","[]"},{"qu","?"},{"cv","cast"},
    };
    for (size_t i = 0; i < sizeof ops / sizeof ops[0]; ++i) {
        if (n == 2 && memcmp(p, ops[i].code, 2) == 0)
            return ops[i].text;
    }
    return NULL;
}

static int dem_parse_ident(DemCtx *d, Buf *name)
{
    if (dem_peek(d) < '0' || dem_peek(d) > '9')
        return 0;
    size_t val = 0;
    while (dem_peek(d) >= '0' && dem_peek(d) <= '9') {
        val = val * 10 + (size_t)(d->s[d->pos++] - '0');
        if (val > d->len)
            return 0;
    }
    if (val == 0 || d->pos + val > d->len)
        return 0;
    buf_put(name, d->s + d->pos, val);
    d->pos += val;
    return 1;
}

static int dem_parse_template_args(DemCtx *d, int depth)
{
    if (dem_peek(d) != 'I')
        return 0;
    d->pos++;
    buf_ch(d->out, '<');
    int first = 1;
    while (d->pos < d->len && dem_peek(d) != 'E') {
        if (!first) dem_lit(d, ", ");
        first = 0;
        if (dem_peek(d) == 'L') {
            d->pos++;
            if (!dem_parse_type(d, depth + 1))
                return 0;
            while (dem_peek(d) == 'n') d->pos++;
            size_t start = d->pos;
            while (d->pos < d->len && d->s[d->pos] != 'E') d->pos++;
            if (dem_peek(d) == 'E') d->pos++;
            if (d->pos > start) {
                buf_ch(d->out, ' ');
                buf_put(d->out, d->s + start, d->pos - start - 1);
            }
        } else if (!dem_parse_type(d, depth + 1)) {
            return 0;
        }
    }
    if (dem_peek(d) == 'E') d->pos++;
    buf_ch(d->out, '>');
    return 1;
}

static int dem_parse_component(DemCtx *d, Buf *comp, int depth)
{
    if (d->pos >= d->len) return 0;
    int c = dem_peek(d);
    if (c >= '0' && c <= '9')
        return dem_parse_ident(d, comp);
    if (dem_starts(d, "St")) {
        d->pos += 2;
        buf_lit(comp, "std");
        return 1;
    }
    if (c == 'S' && d->pos + 1 < d->len) {
        size_t save = d->pos;
        d->pos++;
        if (dem_peek(d) == 't') {
            d->pos++;
            buf_lit(comp, "std");
            return 1;
        }
        size_t idx = 0;
        int have = 0;
        while (d->pos < d->len && dem_peek(d) != '_') {
            int ch = dem_peek(d);
            size_t v;
            if (ch >= '0' && ch <= '9') v = (size_t)(ch - '0');
            else if (ch >= 'A' && ch <= 'Z') v = (size_t)(ch - 'A' + 10);
            else { d->pos = save; return 0; }
            idx = idx * 36 + v;
            have = 1;
            d->pos++;
        }
        if (dem_peek(d) != '_') { d->pos = save; return 0; }
        if (have) idx++;
        if (idx >= (size_t)d->nsubs) {
            d->pos = save;
            return 0;
        }
        d->pos++;
        buf_lit(comp, d->subs[idx]);
        return 1;
    }
    if (c == 'C' || c == 'D') {
        if (d->pos + 1 >= d->len) return 0;
        int kind = d->s[d->pos + 1];
        if (!((c == 'C' && kind >= '1' && kind <= '3')
              || (c == 'D' && kind >= '0' && kind <= '4')))
            return 0;
        d->pos += 2;
        /* Constructor/destructor name comes from the enclosing class. */
        Buf prev = {0};
        if (d->nsubs > 0) buf_lit(&prev, d->subs[d->nsubs - 1]);
        if (c == 'D') buf_ch(comp, '~');
        if (prev.len) {
            const uint8_t *last = prev.data;
            for (size_t i = prev.len; i > 0; --i) {
                if (prev.data[i - 1] == ':' && i >= 2 && prev.data[i - 2] == ':') {
                    last = prev.data + i;
                    break;
                }
            }
            buf_put(comp, last, prev.len - (size_t)(last - prev.data));
        } else {
            buf_lit(comp, c == 'C' ? "ctor" : "dtor");
        }
        free(prev.data);
        return 1;
    }
    const char *op = dem_operator(d->s + d->pos, d->len - d->pos);
    if (op) {
        d->pos += 2;
        buf_lit(comp, "operator");
        if (op[0] != '(' && op[0] != '[')
            buf_ch(comp, ' ');
        buf_lit(comp, op);
        return 1;
    }
    if (c == 'T' && d->pos + 1 < d->len && d->s[d->pos + 1] == 'v') {
        d->pos += 2;
        buf_lit(comp, "{vtable}");
        return 1;
    }
    return 0;
}

static int dem_parse_name(DemCtx *d, int depth)
{
    if (d->pos >= d->len) return 0;
    Buf comp = {0};
    if (dem_peek(d) == 'N') {
        d->pos++;
        while (dem_peek(d) == 'K' || dem_peek(d) == 'V' || dem_peek(d) == 'r')
            d->pos++;
        if (dem_starts(d, "St")) {
            /* Keep std as first component. */
        }
        int count = 0;
        while (d->pos < d->len && dem_peek(d) != 'E') {
            buf_reset(&comp);
            if (!dem_parse_component(d, &comp, depth)) {
                free(comp.data);
                return 0;
            }
            if (count++) dem_lit(d, "::");
            if (dem_peek(d) == 'I') {
                /* Parse template args into a temporary buffer for substitutions. */
                Buf tmp = {0};
                Buf *save = d->out;
                d->out = &tmp;
                buf_put(&tmp, comp.data, comp.len);
                int ok = dem_parse_template_args(d, depth + 1);
                d->out = save;
                if (!ok) { free(tmp.data); free(comp.data); return 0; }
                dem_put(d, (const char *)tmp.data, tmp.len);
                dem_add_sub_buf(d, &tmp);
                free(tmp.data);
            } else {
                dem_put(d, (const char *)comp.data, comp.len);
                dem_add_sub_buf(d, &comp);
            }
        }
        if (dem_peek(d) == 'E') d->pos++;
        else { free(comp.data); return 0; }
        free(comp.data);
        return count > 0;
    }
    if (dem_starts(d, "St")) {
        d->pos += 2;
        dem_lit(d, "std::");
        buf_reset(&comp);
        if (!dem_parse_component(d, &comp, depth)) {
            free(comp.data);
            return 0;
        }
        dem_put(d, (const char *)comp.data, comp.len);
        dem_add_sub_buf(d, &comp);
        free(comp.data);
        return 1;
    }
    if (!dem_parse_component(d, &comp, depth)) {
        free(comp.data);
        return 0;
    }
    if (dem_peek(d) == 'I') {
        Buf tmp = {0};
        buf_put(&tmp, comp.data, comp.len);
        Buf *save = d->out;
        d->out = &tmp;
        int ok = dem_parse_template_args(d, depth + 1);
        d->out = save;
        if (!ok) { free(tmp.data); free(comp.data); return 0; }
        dem_put(d, (const char *)tmp.data, tmp.len);
        dem_add_sub_buf(d, &tmp);
        free(tmp.data);
    } else {
        dem_put(d, (const char *)comp.data, comp.len);
        dem_add_sub_buf(d, &comp);
    }
    free(comp.data);
    return 1;
}

static int dem_builtin(const char c, const char **out)
{
    switch (c) {
    case 'v': *out = "void"; return 1;
    case 'w': *out = "wchar_t"; return 1;
    case 'b': *out = "bool"; return 1;
    case 'c': *out = "char"; return 1;
    case 'a': *out = "signed char"; return 1;
    case 'h': *out = "unsigned char"; return 1;
    case 's': *out = "short"; return 1;
    case 't': *out = "unsigned short"; return 1;
    case 'i': *out = "int"; return 1;
    case 'j': *out = "unsigned int"; return 1;
    case 'l': *out = "long"; return 1;
    case 'm': *out = "unsigned long"; return 1;
    case 'x': *out = "long long"; return 1;
    case 'y': *out = "unsigned long long"; return 1;
    case 'n': *out = "__int128"; return 1;
    case 'o': *out = "unsigned __int128"; return 1;
    case 'f': *out = "float"; return 1;
    case 'd': *out = "double"; return 1;
    case 'e': *out = "long double"; return 1;
    case 'z': *out = "..."; return 1;
    default: return 0;
    }
}

static int dem_parse_type(DemCtx *d, int depth)
{
    if (depth > 16 || d->pos >= d->len)
        return 0;
    int c = dem_peek(d);
    const char *builtin = NULL;
    if (dem_builtin(c, &builtin)) {
        d->pos++;
        dem_lit(d, builtin);
        return 1;
    }
    if (c == 'K' || c == 'V' || c == 'r') {
        d->pos++;
        const char *q = c == 'K' ? "const " : c == 'V' ? "volatile " : "restrict ";
        /* Qualifier follows the qualified type in C++ type spelling. */
        Buf tmp = {0};
        Buf *save = d->out;
        d->out = &tmp;
        int ok = dem_parse_type(d, depth + 1);
        d->out = save;
        if (!ok) { free(tmp.data); return 0; }
        dem_put(d, (const char *)tmp.data, tmp.len);
        dem_lit(d, " ");
        dem_lit(d, q);
        buf_lit(&tmp, " ");
        buf_lit(&tmp, q);
        if (tmp.len && tmp.data[tmp.len - 1] == ' ')
            tmp.len--;
        dem_add_sub_buf(d, &tmp);
        free(tmp.data);
        return 1;
    }
    if (c == 'P' || c == 'R' || c == 'O') {
        d->pos++;
        size_t start = d->out->len;
        if (!dem_parse_type(d, depth + 1))
            return 0;
        dem_lit(d, c == 'P' ? "*" : c == 'R' ? "&" : "&&");
        /* Record the full derived type for later substitutions. */
        Buf tmp = {0};
        buf_put(&tmp, d->out->data + start, d->out->len - start);
        dem_add_sub_buf(d, &tmp);
        free(tmp.data);
        return 1;
    }
    if (c == 'S' && d->pos + 1 < d->len) {
        if (d->s[d->pos + 1] == '_' || (d->s[d->pos + 1] >= '0' && d->s[d->pos + 1] <= '9')
            || (d->s[d->pos + 1] >= 'A' && d->s[d->pos + 1] <= 'Z')) {
            size_t save = d->pos;
            d->pos++;
            if (dem_peek(d) == 't') {
                d->pos++;
                dem_lit(d, "std");
                return 1;
            }
            size_t idx = 0;
            int have = 0;
            while (d->pos < d->len && dem_peek(d) != '_') {
                int ch = dem_peek(d);
                size_t v;
                if (ch >= '0' && ch <= '9') v = (size_t)(ch - '0');
                else if (ch >= 'A' && ch <= 'Z') v = (size_t)(ch - 'A' + 10);
                else break;
                idx = idx * 36 + v;
                have = 1;
                d->pos++;
            }
            if (have) idx++;
            if (dem_peek(d) == '_' && idx < (size_t)d->nsubs) {
                d->pos++;
                dem_lit(d, d->subs[idx]);
                return 1;
            }
            d->pos = save;
        }
        /* Standard abbreviation types Ss, Sa, Sb, Si, So, Sd. */
        if (d->pos + 2 <= d->len) {
            const char *abbr = NULL;
            if (memcmp(d->s + d->pos, "Ss", 2) == 0) abbr = "std::string";
            else if (memcmp(d->s + d->pos, "Sa", 2) == 0) abbr = "std::allocator";
            else if (memcmp(d->s + d->pos, "Sb", 2) == 0) abbr = "std::basic_string";
            else if (memcmp(d->s + d->pos, "Si", 2) == 0) abbr = "std::istream";
            else if (memcmp(d->s + d->pos, "So", 2) == 0) abbr = "std::ostream";
            else if (memcmp(d->s + d->pos, "Sd", 2) == 0) abbr = "std::iostream";
            if (abbr) {
                d->pos += 2;
                dem_lit(d, abbr);
                if (dem_peek(d) == 'I' && !dem_parse_template_args(d, depth + 1))
                    return 0;
                return 1;
            }
        }
    }
    if (c == 'N' || c == 'Z') {
        return dem_parse_name(d, depth + 1);
    }
    if (c == 'T' && d->pos + 1 < d->len && d->s[d->pos + 1] == '_') {
        d->pos += 2;
        dem_lit(d, "T");
        return 1;
    }
    if (c >= '0' && c <= '9') {
        Buf comp = {0};
        if (!dem_parse_ident(d, &comp)) { free(comp.data); return 0; }
        dem_put(d, (const char *)comp.data, comp.len);
        dem_add_sub_buf(d, &comp);
        free(comp.data);
        if (dem_peek(d) == 'I' && !dem_parse_template_args(d, depth + 1))
            return 0;
        return 1;
    }
    if (c == 'F') {
        d->pos++;
        dem_lit(d, "F");
        while (dem_peek(d) != 'E' && d->pos < d->len) {
            if (!dem_parse_type(d, depth + 1))
                return 0;
            if (dem_peek(d) != 'E') dem_lit(d, ", ");
        }
        if (dem_peek(d) == 'E') d->pos++;
        return 1;
    }
    if (c == 'A') {
        d->pos++;
        size_t start = d->pos;
        while (d->pos < d->len && dem_peek(d) != '_') d->pos++;
        if (dem_peek(d) != '_') return 0;
        size_t n = d->pos - start;
        d->pos++;
        if (!dem_parse_type(d, depth + 1)) return 0;
        buf_ch(d->out, '[');
        if (n) buf_put(d->out, d->s + start, n);
        buf_ch(d->out, ']');
        return 1;
    }
    return 0;
}

static int demangle_symbol(const uint8_t *src, size_t len, Buf *out)
{
    if (!src || len < 3 || src[0] != '_')
        return 0;
    int is_rust = 0;
    if (len >= 3 && src[1] == 'Z' && src[2] == 'N') {
        /* Both C++ nested names and legacy Rust names use this prefix. */
        if (len >= 20 && src[len - 1] == 'E' && src[len - 19] == 'h') {
            int hex = 1;
            for (size_t i = len - 18; i < len - 1; ++i)
                if (!((src[i] >= '0' && src[i] <= '9') || (src[i] >= 'a' && src[i] <= 'f')))
                    hex = 0;
            if (hex) is_rust = 1;
        }
        for (size_t i = 3; i < len; ++i)
            if (src[i] == '$') is_rust = 1;
    }
    if (!(src[1] == 'Z' || (is_rust && src[1] == 'R')))
        return 0;
    if (src[1] == 'R') {
        /* Rust v0 mangling: expose a readable but conservative form. */
        return 0;
    }
    DemCtx d;
    memset(&d, 0, sizeof d);
    d.s = src;
    d.len = len;
    d.pos = 2;
    d.out = out;
    if (!dem_parse_name(&d, 0))
        return 0;
    if (d.pos < d.len && dem_peek(&d) != '.') {
        int tcount = 0;
        buf_ch(out, '(');
        while (d.pos < d.len) {
            size_t before = out->len;
            if (tcount) dem_lit(&d, ", ");
            before = out->len;
            if (!dem_parse_type(&d, 0))
                return 0;
            if (tcount == 0 && out->len - before == 4
                && memcmp(out->data + before, "void", 4) == 0 && d.pos >= d.len) {
                out->len = before;
                break;
            }
            tcount++;
        }
        buf_ch(out, ')');
    }
    int stripped_rust = 0;
    while (out->len >= 19) {
        int ok = 1;
        size_t tail = out->len;
        if (out->data[tail - 17] != 'h' || out->data[tail - 18] != ':' || out->data[tail - 19] != ':')
            break;
        for (size_t i = tail - 16; i < tail; ++i)
            if (!((out->data[i] >= '0' && out->data[i] <= '9')
                  || (out->data[i] >= 'a' && out->data[i] <= 'f'))) {
                ok = 0; break;
            }
        if (!ok) break;
        out->len -= 19;
        stripped_rust = 1;
    }
    if (is_rust || stripped_rust || memchr(out->data, '$', out->len)) {
        /* Rust legacy escapes like $LT$/$GT$/$u20$. */
        Buf fixed = {0};
        for (size_t i = 0; i < out->len; ) {
            if (out->data[i] == '$' && i + 1 < out->len) {
                if (out->len - i >= 4 && memcmp(out->data + i, "$LT$", 4) == 0) { buf_ch(&fixed, '<'); i += 4; continue; }
                if (out->len - i >= 4 && memcmp(out->data + i, "$GT$", 4) == 0) { buf_ch(&fixed, '>'); i += 4; continue; }
                if (out->len - i >= 4 && memcmp(out->data + i, "$LP$", 4) == 0) { buf_ch(&fixed, '('); i += 4; continue; }
                if (out->len - i >= 4 && memcmp(out->data + i, "$RP$", 4) == 0) { buf_ch(&fixed, ')'); i += 4; continue; }
                if (out->len - i >= 4 && memcmp(out->data + i, "$BP$", 4) == 0) { buf_ch(&fixed, '*'); i += 4; continue; }
                if (out->len - i >= 4 && memcmp(out->data + i, "$RF$", 4) == 0) { buf_ch(&fixed, '&'); i += 4; continue; }
                if (out->len - i >= 5 && memcmp(out->data + i, "$u20$", 5) == 0) { buf_ch(&fixed, ' '); i += 5; continue; }
            }
            buf_ch(&fixed, (char)out->data[i++]);
        }
        buf_reset(out);
        buf_put(out, fixed.data, fixed.len);
        free(fixed.data);
    }
    return out->len > 0;
}

static void emit_demangled_field(Buf *out, const uint8_t *name, size_t name_len, int *first)
{
    if (!name || name_len < 3 || name[0] != '_'
        || !(name[1] == 'Z' || name[1] == 'R'))
        return;
    Buf dm = {0};
    if (!demangle_symbol(name, name_len, &dm)) {
        free(dm.data);
        return;
    }
    if (dm.len == name_len && memcmp(dm.data, name, dm.len) == 0) {
        free(dm.data);
        return;
    }
    buf_key(out, "demangled", first);
    buf_json_str(out, dm.data, dm.len);
    free(dm.data);
}

