/* Annotation lookup helpers are implemented in 20_features.inc. */
static int note_lookup_va(uint64_t va, uint8_t kind, char *out, size_t cap);
static int note_c_name_for_va(uint64_t va, char *out, size_t cap);
static int notes_any_for_image(void);

/* Function / CFG / callgraph / references queries                           */

static void emit_func_name(Buf *out, const RexFunc *f)
{
    if (f && f->addr) {
        char an[1024];
        if (note_lookup_va(f->addr, 0, an, sizeof an) && an[0]) {
            buf_json_cstr(out, an, strlen(an));
            return;
        }
    }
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

typedef struct {
    const uint8_t *s;
    size_t len;
    size_t pos;
    Buf *out;
    int depth;
} RvCtx;

static int rv_peek(RvCtx *c)
{
    return c->pos < c->len ? c->s[c->pos] : -1;
}

static int rv_eat(RvCtx *c, int ch)
{
    if (rv_peek(c) == ch) { c->pos++; return 1; }
    return 0;
}

static int rv_digit10(RvCtx *c)
{
    int ch = rv_peek(c);
    if (ch < '0' || ch > '9') return -1;
    c->pos++;
    return ch - '0';
}

static int rv_digit62(RvCtx *c)
{
    int ch = rv_peek(c);
    if (ch >= '0' && ch <= '9') { c->pos++; return ch - '0'; }
    if (ch >= 'a' && ch <= 'z') { c->pos++; return 10 + ch - 'a'; }
    if (ch >= 'A' && ch <= 'Z') { c->pos++; return 36 + ch - 'A'; }
    return -1;
}

static int rv_integer62(RvCtx *c, uint64_t *out)
{
    if (rv_eat(c, '_')) { *out = 0; return 1; }
    uint64_t x = 0;
    for (;;) {
        if (rv_eat(c, '_')) break;
        int d = rv_digit62(c);
        if (d < 0) return 0;
        if (x > (UINT64_MAX - (uint64_t)d) / 62) return 0;
        x = x * 62 + (uint64_t)d;
    }
    *out = x + 1;
    return 1;
}

static int rv_disambiguator(RvCtx *c, uint64_t *out)
{
    if (!rv_eat(c, 's')) { if (out) *out = 0; return 1; }
    uint64_t v = 0;
    if (!rv_integer62(c, &v)) return 0;
    if (out) *out = v + 1;
    return 1;
}

static int rv_ident(RvCtx *c, const uint8_t **text, size_t *len)
{
    int puny = rv_eat(c, 'u');
    int d = rv_digit10(c);
    if (d < 0) return 0;
    uint64_t n = (uint64_t)d;
    while (rv_peek(c) >= '0' && rv_peek(c) <= '9') {
        n = n * 10 + (uint64_t)rv_digit10(c);
        if (n > c->len) return 0;
    }
    rv_eat(c, '_');
    if (n > c->len - c->pos) return 0;
    *text = c->s + c->pos;
    *len = (size_t)n;
    c->pos += (size_t)n;
    if (puny) {
        /* Return ASCII prefix before the final '_' when present. */
        for (size_t i = *len; i > 0; --i) {
            if ((*text)[i - 1] == '_') { *len = i - 1; break; }
        }
    }
    return 1;
}

static int rv_print_type(RvCtx *c);
static int rv_print_path(RvCtx *c, int in_value);

static int rv_const(RvCtx *c)
{
    int tag = rv_peek(c);
    if (tag < 0) return 0;
    c->pos++;
    if (tag == 'p') { buf_ch(c->out, '_'); return 1; }
    if (tag == 'b') {
        uint64_t v = 0;
        int any = 0;
        while (rv_peek(c) >= '0' && rv_peek(c) <= '9' || (rv_peek(c) >= 'a' && rv_peek(c) <= 'f')) {
            int h = rv_peek(c);
            int d = h <= '9' ? h - '0' : h - 'a' + 10;
            c->pos++; any = 1;
            if (v <= UINT64_MAX / 16) v = v * 16 + (uint64_t)d;
        }
        if (!any || !rv_eat(c, '_')) return 0;
        buf_lit(c->out, v == 0 ? "false" : "true");
        return 1;
    }
    if ((tag >= 'a' && tag <= 'y') || tag == 'h' || tag == 't' || tag == 'm' || tag == 'y' || tag == 'o') {
        int neg = (tag >= 'a' && tag <= 'n') && rv_eat(c, 'n');
        uint64_t v = 0;
        int any = 0;
        for (;;) {
            int ch = rv_peek(c);
            if (ch == '_') { c->pos++; break; }
            int d;
            if (ch >= '0' && ch <= '9') d = ch - '0';
            else if (ch >= 'a' && ch <= 'f') d = ch - 'a' + 10;
            else return 0;
            c->pos++; any = 1;
            if (v <= UINT64_MAX / 16) v = v * 16 + (uint64_t)d;
        }
        if (!any) return 0;
        if (neg) buf_ch(c->out, '-');
        buf_dec(c->out, v);
        return 1;
    }
    return 0;
}

static int rv_generic_arg(RvCtx *c)
{
    if (rv_eat(c, 'L')) {
        uint64_t v = 0;
        if (!rv_integer62(c, &v)) return 0;
        buf_lit(c->out, "'_");
        return 1;
    }
    if (rv_eat(c, 'K'))
        return rv_const(c);
    return rv_print_type(c);
}

static int rv_backref_pos(RvCtx *c, size_t *pos)
{
    if (!rv_eat(c, 'B')) return 0;
    size_t at = c->pos;
    uint64_t idx = 0;
    if (!rv_integer62(c, &idx)) return 0;
    if (idx >= at || idx >= c->len) return 0;
    *pos = (size_t)idx;
    return 1;
}

static int rv_print_generics(RvCtx *c)
{
    buf_ch(c->out, '<');
    int count = 0;
    while (rv_peek(c) != 'E' && rv_peek(c) >= 0) {
        if (count++) buf_lit(c->out, ", ");
        if (!rv_generic_arg(c)) return 0;
    }
    if (!rv_eat(c, 'E')) return 0;
    buf_ch(c->out, '>');
    return 1;
}

static int rv_print_path_inner(RvCtx *c, int in_value)
{
    if (++c->depth > 64) return 0;
    int tag = rv_peek(c);
    if (tag < 0) return 0;
    c->pos++;
    int ok = 0;
    if (tag == 'C') {
        if (!rv_disambiguator(c, NULL)) goto out;
        const uint8_t *id = NULL; size_t il = 0;
        if (!rv_ident(c, &id, &il)) goto out;
        buf_put(c->out, id, il);
        ok = 1;
    } else if (tag == 'N') {
        int ns = rv_peek(c);
        if (ns < 0) goto out;
        c->pos++;
        if (!((ns >= 'A' && ns <= 'Z') || (ns >= 'a' && ns <= 'z'))) goto out;
        if (!rv_print_path_inner(c, in_value)) goto out;
        uint64_t dis = 0;
        if (!rv_disambiguator(c, &dis)) goto out;
        const uint8_t *id = NULL; size_t il = 0;
        if (!rv_ident(c, &id, &il)) goto out;
        if (ns >= 'A' && ns <= 'Z') {
            buf_lit(c->out, "::{");
            if (ns == 'C') buf_lit(c->out, "closure");
            else if (ns == 'S') buf_lit(c->out, "shim");
            else { buf_ch(c->out, (char)ns); }
            if (il) { buf_ch(c->out, ':'); buf_put(c->out, id, il); }
            buf_ch(c->out, '#'); buf_dec(c->out, dis >= 10 ? dis - 10 : dis);
            buf_ch(c->out, '}');
        } else if (il) {
            buf_lit(c->out, "::");
            buf_put(c->out, id, il);
        }
        ok = 1;
    } else if (tag == 'M' || tag == 'X' || tag == 'Y') {
        if (tag != 'Y') {
            if (!rv_disambiguator(c, NULL)) goto out;
            size_t mark = c->out->len;
            if (!rv_print_path_inner(c, 0)) goto out;
            c->out->len = mark;
        }
        buf_ch(c->out, '<');
        if (!rv_print_type(c)) goto out;
        if (tag != 'M') {
            buf_lit(c->out, " as ");
            if (!rv_print_path_inner(c, 0)) goto out;
        }
        buf_ch(c->out, '>');
        ok = 1;
    } else if (tag == 'I') {
        if (!rv_print_path_inner(c, in_value)) goto out;
        if (in_value) buf_lit(c->out, "::");
        if (!rv_print_generics(c)) goto out;
        ok = 1;
    } else if (tag == 'B') {
        c->pos--;
        size_t at = 0;
        if (!rv_backref_pos(c, &at)) goto out;
        size_t save = c->pos;
        c->pos = at;
        ok = rv_print_path_inner(c, in_value);
        c->pos = save;
    }
out:
    c->depth--;
    return ok;
}

static int rv_print_path(RvCtx *c, int in_value)
{
    return rv_print_path_inner(c, in_value);
}

static const char *rv_basic_type(int tag)
{
    switch (tag) {
    case 'b': return "bool";
    case 'c': return "char";
    case 'e': return "str";
    case 'u': return "()";
    case 'a': return "i8";
    case 's': return "i16";
    case 'l': return "i32";
    case 'x': return "i64";
    case 'n': return "i128";
    case 'i': return "isize";
    case 'h': return "u8";
    case 't': return "u16";
    case 'm': return "u32";
    case 'y': return "u64";
    case 'o': return "u128";
    case 'j': return "usize";
    case 'f': return "f32";
    case 'd': return "f64";
    case 'z': return "!";
    case 'p': return "_";
    case 'v': return "...";
    default: return NULL;
    }
}

static int rv_print_type_inner(RvCtx *c)
{
    if (++c->depth > 64) return 0;
    int tag = rv_peek(c);
    if (tag < 0) { c->depth--; return 0; }
    if (tag == 'w') { c->pos++; tag = rv_peek(c); if (tag < 0) { c->depth--; return 0; } }
    const char *basic = rv_basic_type(tag);
    if (basic) {
        c->pos++;
        buf_lit(c->out, basic);
        c->depth--;
        return 1;
    }
    int ok = 0;
    if (tag == 'R' || tag == 'Q' || tag == 'P' || tag == 'O') {
        c->pos++;
        if (tag == 'R' || tag == 'Q') {
            buf_ch(c->out, '&');
            if (rv_eat(c, 'L')) {
                uint64_t lt = 0;
                if (!rv_integer62(c, &lt)) goto out;
                if (lt) buf_lit(c->out, "'_ ");
            }
            if (tag == 'Q') buf_lit(c->out, "mut ");
        } else {
            buf_ch(c->out, '*');
            buf_lit(c->out, tag == 'P' ? "const " : "mut ");
        }
        if (!rv_print_type_inner(c)) goto out;
        ok = 1;
    } else if (tag == 'A' || tag == 'S') {
        c->pos++;
        buf_ch(c->out, '[');
        if (!rv_print_type_inner(c)) goto out;
        if (tag == 'A') { buf_lit(c->out, "; "); if (!rv_const(c)) goto out; }
        buf_ch(c->out, ']');
        ok = 1;
    } else if (tag == 'T') {
        c->pos++;
        buf_ch(c->out, '(');
        int count = 0;
        while (rv_peek(c) != 'E' && rv_peek(c) >= 0) {
            if (count++) buf_lit(c->out, ", ");
            if (!rv_print_type_inner(c)) goto out;
        }
        if (!rv_eat(c, 'E')) goto out;
        if (count == 1) buf_ch(c->out, ',');
        buf_ch(c->out, ')');
        ok = 1;
    } else if (tag == 'F') {
        c->pos++;
        int is_unsafe = rv_eat(c, 'U');
        int has_abi = 0;
        const uint8_t *abi = NULL; size_t abil = 0;
        if (rv_eat(c, 'K')) {
            if (rv_eat(c, 'C')) { has_abi = 1; abi = (const uint8_t *)"C"; abil = 1; }
            else if (!rv_ident(c, &abi, &abil)) goto out;
            has_abi = 1;
        }
        if (is_unsafe) buf_lit(c->out, "unsafe ");
        if (has_abi) {
            buf_lit(c->out, "extern \"");
            buf_put(c->out, abi, abil);
            buf_lit(c->out, "\" ");
        }
        buf_lit(c->out, "fn(");
        int count = 0;
        while (rv_peek(c) != 'E' && rv_peek(c) >= 0) {
            if (count++) buf_lit(c->out, ", ");
            if (!rv_print_type_inner(c)) goto out;
        }
        if (!rv_eat(c, 'E')) goto out;
        buf_ch(c->out, ')');
        if (!rv_eat(c, 'u')) {
            buf_lit(c->out, " -> ");
            if (!rv_print_type_inner(c)) goto out;
        }
        ok = 1;
    } else if (tag == 'B') {
        size_t at = 0;
        if (!rv_backref_pos(c, &at)) goto out;
        size_t save = c->pos;
        c->pos = at;
        ok = rv_print_type_inner(c);
        c->pos = save;
    } else if (tag == 'D') {
        c->pos++;
        buf_lit(c->out, "dyn ");
        int count = 0;
        while (rv_peek(c) != 'E' && rv_peek(c) >= 0) {
            if (count++) buf_lit(c->out, " + ");
            if (!rv_print_path_inner(c, 0)) goto out;
            while (rv_eat(c, 'p')) {
                const uint8_t *id = NULL; size_t il = 0;
                if (!rv_ident(c, &id, &il)) goto out;
                buf_lit(c->out, "<"); buf_put(c->out, id, il); buf_lit(c->out, " = ");
                if (!rv_print_type_inner(c)) goto out;
                buf_ch(c->out, '>');
            }
        }
        if (!rv_eat(c, 'E')) goto out;
        if (rv_eat(c, 'L')) {
            uint64_t lt = 0;
            if (!rv_integer62(c, &lt)) goto out;
        }
        ok = 1;
    } else if ((tag >= 'A' && tag <= 'Z') || tag == 'B') {
        /* Path-encoded types (N/C/M/X/Y/I...). */
        ok = rv_print_path_inner(c, 0);
    }
out:
    c->depth--;
    return ok;
}

static int rv_print_type(RvCtx *c)
{
    return rv_print_type_inner(c);
}

static int rust_v0_demangle(const uint8_t *src, size_t len, Buf *out)
{
    const uint8_t *inner = NULL;
    size_t ilen = 0;
    if (len > 2 && src[0] == '_' && src[1] == 'R') {
        inner = src + 2; ilen = len - 2;
    } else if (len > 3 && src[0] == '_' && src[1] == '_' && src[2] == 'R') {
        inner = src + 3; ilen = len - 3;
    } else {
        return 0;
    }
    if (ilen == 0 || inner[0] < 'A' || inner[0] > 'Z')
        return 0;
    for (size_t i = 0; i < ilen; ++i)
        if (inner[i] & 0x80) return 0;
    RvCtx c = { .s = inner, .len = ilen, .pos = 0, .out = out, .depth = 0 };
    size_t mark = out->len;
    if (!rv_print_path_inner(&c, 1) || out->len == mark) {
        out->len = mark;
        return 0;
    }
    /* Optional instantiating crate path. */
    if (c.pos < c.len && c.s[c.pos] >= 'A' && c.s[c.pos] <= 'Z') {
        size_t before_crate = out->len;
        if (rv_print_path_inner(&c, 0)) {
            /* rustc-demangle does not print the instantiating crate. */
            out->len = before_crate;
        } else {
            out->len = mark;
            return 0;
        }
    }
    while (c.pos < c.len && c.s[c.pos] != '.') {
        if (!rv_generic_arg(&c)) break;
    }
    if (c.pos < c.len && c.s[c.pos] == '.') {
        /* Vendor suffix: keep readable punctuation, drop raw escapes. */
        for (size_t i = c.pos; i < c.len; ++i) {
            uint8_t ch = c.s[i];
            if (ch >= 32 && ch < 127) buf_ch(out, (char)ch);
        }
    }
    return out->len > mark;
}

static int go_normalize_symbol(const uint8_t *src, size_t len, Buf *out)
{
    int changed = 0;
    for (size_t i = 0; i < len; ) {
        if (i + 1 < len && src[i] == 0xc2 && src[i + 1] == 0xb7) {
            buf_ch(out, '.');
            i += 2;
            changed = 1;
        } else if (i + 2 < len && src[i] == '%' ) {
            int h1 = src[i + 1], h2 = src[i + 2];
            int v1 = (h1 >= '0' && h1 <= '9') ? h1 - '0' :
                     (h1 >= 'a' && h1 <= 'f') ? h1 - 'a' + 10 :
                     (h1 >= 'A' && h1 <= 'F') ? h1 - 'A' + 10 : -1;
            int v2 = (h2 >= '0' && h2 <= '9') ? h2 - '0' :
                     (h2 >= 'a' && h2 <= 'f') ? h2 - 'a' + 10 :
                     (h2 >= 'A' && h2 <= 'F') ? h2 - 'A' + 10 : -1;
            if (v1 >= 0 && v2 >= 0) {
                buf_ch(out, (char)((v1 << 4) | v2));
                i += 3;
                changed = 1;
            } else {
                buf_ch(out, src[i++]);
            }
        } else {
            buf_ch(out, src[i++]);
        }
    }
    static const char abi0[] = ".abi0";
    static const char abiint[] = ".abiinternal";
    if (out->len > sizeof abiint - 1
        && memcmp(out->data + out->len - (sizeof abiint - 1), abiint, sizeof abiint - 1) == 0) {
        out->len -= sizeof abiint - 1;
        changed = 1;
    } else if (out->len > sizeof abi0 - 1
        && memcmp(out->data + out->len - (sizeof abi0 - 1), abi0, sizeof abi0 - 1) == 0) {
        out->len -= sizeof abi0 - 1;
        changed = 1;
    }
    return changed;
}

static int demangle_symbol(const uint8_t *src, size_t len, Buf *out)
{
    if (!src || len == 0)
        return 0;
    if (src[0] == '?' && len >= 4) {
        Buf ms = {0};
        if (msvc_demangle(src, len, &ms) && ms.len) {
            buf_put(out, ms.data, ms.len);
            free(ms.data);
            return 1;
        }
        free(ms.data);
        return 0;
    }
    if (len >= 2 && src[0] == '_' && src[1] == 'R')
        return rust_v0_demangle(src, len, out);
    if (len >= 3 && src[0] == '_' && src[1] == '_' && src[2] == 'R')
        return rust_v0_demangle(src, len, out);
    if (!(len >= 3 && src[0] == '_' && (src[1] == 'Z' || src[1] == 'R'))) {
        Buf g = {0};
        if (go_normalize_symbol(src, len, &g)) {
            buf_put(out, g.data, g.len);
            free(g.data);
            return 1;
        }
        free(g.data);
        return 0;
    }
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
    if (src[1] == 'R')
        return rust_v0_demangle(src, len, out);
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
    if (!name || name_len < 3)
        return;
    int interesting = (name[0] == '?')
        || (name[0] == '_' && (name[1] == 'Z' || name[1] == 'R'))
        || (name_len >= 2 && name[0] == '_' && name[1] == '_');
    if (!interesting) {
        for (size_t i = 0; i < name_len; ++i) {
            if (name[i] == '%' || name[i] == 0xc2
                || (name_len - i >= 4 && memcmp(name + i, ".abi", 4) == 0)) {
                interesting = 1;
                break;
            }
        }
    }
    if (!interesting)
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

