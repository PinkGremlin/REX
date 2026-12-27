/* Bounded Microsoft Visual C++ symbol demangler (x86/x64 function and data
   encodings, primitive/pointer/reference/array/tag types, common operators
   and class/namespace scopes). Unsupported encodings return 0 so callers keep
   the original symbol. No global state or unbounded recursion. */

typedef struct {
    const uint8_t *s;
    size_t len;
    size_t pos;
    int err;
    char refs[10][96];
    int nrefs;
} MsCtx;

static void ms_memorize(MsCtx *m, const char *name, size_t n)
{
    if (!m || m->nrefs >= 10 || !name || !n)
        return;
    for (int i = 0; i < m->nrefs; ++i)
        if (strlen(m->refs[i]) == n && memcmp(m->refs[i], name, n) == 0)
            return;
    if (n >= sizeof m->refs[0]) n = sizeof m->refs[0] - 1;
    memcpy(m->refs[m->nrefs], name, n);
    m->refs[m->nrefs][n] = 0;
    m->nrefs++;
}

static int ms_backref(MsCtx *m, char *out, size_t cap, size_t *olen)
{
    if (m->pos >= m->len || m->s[m->pos] < '0' || m->s[m->pos] > '9')
        return 0;
    int idx = m->s[m->pos++] - '0';
    if (idx < 0 || idx >= m->nrefs) { m->err = 1; return 0; }
    size_t n = strlen(m->refs[idx]);
    if (n >= cap) n = cap - 1;
    memcpy(out, m->refs[idx], n);
    out[n] = 0;
    if (olen) *olen = n;
    return 1;
}

static int ms_peek(const MsCtx *m)
{
    return m->pos < m->len ? m->s[m->pos] : -1;
}

static void ms_fail(MsCtx *m)
{
    m->err = 1;
}

static int ms_eat(MsCtx *m, char c)
{
    if (m->pos < m->len && m->s[m->pos] == (uint8_t)c) {
        m->pos++;
        return 1;
    }
    return 0;
}

static int ms_number(MsCtx *m, uint64_t *out, int *neg)
{
    if (neg) *neg = 0;
    if (ms_eat(m, '?')) {
        if (neg) *neg = 1;
    }
    if (m->pos >= m->len) return 0;
    int c = m->s[m->pos];
    if (c >= '0' && c <= '9') {
        *out = (uint64_t)(c - '0' + 1);
        m->pos++;
        return 1;
    }
    uint64_t v = 0;
    int any = 0;
    while (m->pos < m->len) {
        c = m->s[m->pos++];
        if (c == '@') {
            if (!any) return 0;
            *out = v;
            return 1;
        }
        if (c < 'A' || c > 'P') return 0;
        uint64_t d = (uint64_t)(c <= 'J' ? c - 'A' : 10 + c - 'K');
        if (v > (UINT64_MAX >> 4)) return 0;
        v = (v << 4) | d;
        any = 1;
    }
    return 0;
}

static const char *ms_operator_basic(int c)
{
    switch (c) {
    case '2': return "operator new";
    case '3': return "operator delete";
    case '4': return "operator=";
    case '5': return "operator>>";
    case '6': return "operator<<";
    case '7': return "operator!";
    case '8': return "operator==";
    case '9': return "operator!=";
    case 'A': return "operator[]";
    case 'C': return "operator->";
    case 'D': return "operator*";
    case 'E': return "operator++";
    case 'F': return "operator--";
    case 'G': return "operator-";
    case 'H': return "operator+";
    case 'I': return "operator&";
    case 'J': return "operator->*";
    case 'K': return "operator/";
    case 'L': return "operator%";
    case 'M': return "operator<";
    case 'N': return "operator<=";
    case 'O': return "operator>";
    case 'P': return "operator>=";
    case 'Q': return "operator,";
    case 'R': return "operator()";
    case 'S': return "operator~";
    case 'T': return "operator^";
    case 'U': return "operator|";
    case 'V': return "operator&&";
    case 'W': return "operator||";
    case 'X': return "operator*=";
    case 'Y': return "operator+=";
    case 'Z': return "operator-=";
    default: return NULL;
    }
}

static const char *ms_operator_under(int c)
{
    switch (c) {
    case '0': return "operator/=";
    case '1': return "operator%=";
    case '2': return "operator>>=";
    case '3': return "operator<<=";
    case '4': return "operator&=";
    case '5': return "operator|=";
    case '6': return "operator^=";
    case 'D': return "operator delete";
    case 'E': return "operator delete[]";
    case 'G': return "operator delete";
    case 'U': return "operator new[]";
    case 'V': return "operator delete[]";
    default: return NULL;
    }
}

static int ms_simple_component(MsCtx *m, char *out, size_t cap, size_t *olen)
{
    size_t start = m->pos;
    while (m->pos < m->len && m->s[m->pos] != '@')
        m->pos++;
    if (m->pos >= m->len || m->pos == start) return 0;
    size_t n = m->pos - start;
    if (n >= cap) n = cap - 1;
    memcpy(out, m->s + start, n);
    out[n] = 0;
    if (olen) *olen = n;
    m->pos++; /* consume '@' */
    return 1;
}

typedef struct {
    char comp[24][96];
    size_t clen[24];
    int n;
    char leaf[96]; /* display name of unqualified component */
    size_t leaflen;
    int is_ctor;
    int is_dtor;
} MsName;

static int ms_qualified_name(MsCtx *m, MsName *nm)
{
    memset(nm, 0, sizeof *nm);
    int c = ms_peek(m);
    if (c == '?') {
        m->pos++;
        if (m->pos >= m->len) return 0;
        int g = m->s[m->pos++];
        if (g == '0' || g == '1') {
            nm->is_ctor = g == '0';
            nm->is_dtor = g == '1';
            nm->leaf[0] = 0;
            nm->leaflen = 0;
        } else if (g == '_') {
            if (m->pos >= m->len) return 0;
            int c2 = m->s[m->pos++];
            const char *op = NULL;
            if (c2 == '_') {
                if (m->pos >= m->len) return 0;
                int c3 = m->s[m->pos++];
                if (c3 == 'L') op = "operator co_await";
                else if (c3 == 'M') op = "operator<=>";
                else return 0;
            } else {
                op = ms_operator_under(c2);
            }
            if (!op) return 0;
            size_t l = strlen(op);
            if (l >= sizeof nm->leaf) return 0;
            memcpy(nm->leaf, op, l + 1);
            nm->leaflen = l;
        } else {
            const char *op = ms_operator_basic(g);
            if (!op) return 0;
            size_t l = strlen(op);
            if (l >= sizeof nm->leaf) return 0;
            memcpy(nm->leaf, op, l + 1);
            nm->leaflen = l;
        }
    } else {
        if (ms_peek(m) >= '0' && ms_peek(m) <= '9') {
            if (!ms_backref(m, nm->leaf, sizeof nm->leaf, &nm->leaflen))
                return 0;
        } else if (!ms_simple_component(m, nm->leaf, sizeof nm->leaf, &nm->leaflen)) {
            return 0;
        } else {
            ms_memorize(m, nm->leaf, nm->leaflen);
        }
    }
    while (m->pos < m->len && m->s[m->pos] != '@') {
        if (nm->n >= 24) return 0;
        char *dst = nm->comp[nm->n];
        size_t l = 0;
        if (m->s[m->pos] == '?')
            return 0; /* templates are intentionally unsupported */
        if (m->s[m->pos] >= '0' && m->s[m->pos] <= '9') {
            if (!ms_backref(m, dst, sizeof nm->comp[0], &l)) return 0;
            if (!ms_eat(m, '@')) return 0;
        } else {
            if (!ms_simple_component(m, dst, sizeof nm->comp[0], &l))
                return 0;
            ms_memorize(m, dst, l);
        }
        nm->clen[nm->n++] = l;
    }
    if (!ms_eat(m, '@')) return 0;
    if (nm->is_ctor || nm->is_dtor) {
        if (nm->n < 1) return 0;
        const char *cls = nm->comp[0];
        size_t l = strlen(cls);
        if (l + 2 >= sizeof nm->leaf) return 0;
        if (nm->is_dtor) {
            nm->leaf[0] = '~';
            memcpy(nm->leaf + 1, cls, l + 1);
        } else {
            memcpy(nm->leaf, cls, l + 1);
        }
        nm->leaflen = nm->is_dtor ? l + 1 : l;
    }
    return 1;
}

static void ms_append_name(Buf *b, const MsName *nm)
{
    for (int i = nm->n - 1; i >= 0; --i) {
        buf_put(b, (const uint8_t *)nm->comp[i], nm->clen[i]);
        buf_lit(b, "::");
    }
    buf_put(b, (const uint8_t *)nm->leaf, nm->leaflen);
}

static int ms_type(MsCtx *m, Buf *out, int depth, int mangle_quals);

static const char *ms_primitive(MsCtx *m, int *is_void)
{
    if (is_void) *is_void = 0;
    if (m->pos >= m->len) return NULL;
    int c = m->s[m->pos++];
    switch (c) {
    case 'X': if (is_void) *is_void = 1; return "void";
    case 'D': return "char";
    case 'C': return "signed char";
    case 'E': return "unsigned char";
    case 'F': return "short";
    case 'G': return "unsigned short";
    case 'H': return "int";
    case 'I': return "unsigned int";
    case 'J': return "long";
    case 'K': return "unsigned long";
    case 'M': return "float";
    case 'N': return "double";
    case 'O': return "long double";
    case '_': {
        if (m->pos >= m->len) return NULL;
        int f = m->s[m->pos++];
        switch (f) {
        case 'N': return "bool";
        case 'J': return "__int64";
        case 'K': return "unsigned __int64";
        case 'W': return "wchar_t";
        case 'Q': return "char8_t";
        case 'S': return "char16_t";
        case 'U': return "char32_t";
        case 'P': return "auto";
        case 'T': return "decltype(auto)";
        default: return NULL;
        }
    }
    default:
        m->pos--;
        return NULL;
    }
}

static int ms_type(MsCtx *m, Buf *out, int depth, int mangle_quals)
{
    if (m->err || depth > 16 || m->pos >= m->len) { ms_fail(m); return 0; }
    int q_const = 0, q_vol = 0;
    if (mangle_quals) {
        int q = ms_peek(m);
        if (q == 'A' || q == 'Q') m->pos++;
        else if (q == 'B' || q == 'R') { q_const = 1; m->pos++; }
        else if (q == 'C' || q == 'S') { q_vol = 1; m->pos++; }
        else if (q == 'D' || q == 'T') { q_const = q_vol = 1; m->pos++; }
        else return 0;
    } else if (ms_eat(m, '?')) {
        int q = ms_peek(m);
        if (q == 'Q' || q == 'A') m->pos++;
        else if (q == 'R' || q == 'B') { q_const = 1; m->pos++; }
        else if (q == 'S' || q == 'C') { q_vol = 1; m->pos++; }
        else if (q == 'T' || q == 'D') { q_const = q_vol = 1; m->pos++; }
        else return 0;
    }
    if (m->pos >= m->len) { ms_fail(m); return 0; }
    int c = ms_peek(m);
    Buf base = {0};
    if (c == 'A' || c == 'P' || c == 'Q' || c == 'R' || c == 'S') {
        m->pos++;
        int affinity = c == 'A' ? 1 : 0; /* ref or ptr */
        int pconst = c == 'Q', pvol = c == 'R', pcv = c == 'S';
        while (m->pos < m->len && (m->s[m->pos] == 'E' || m->s[m->pos] == 'I'
                                   || m->s[m->pos] == 'F'))
            m->pos++;
        if (ms_peek(m) == '6' || ms_peek(m) == '8') return 0;
        Buf poi = {0};
        if (!ms_type(m, &poi, depth + 1, 1)) {
            free(base.data); free(poi.data); return 0;
        }
        buf_put(&base, poi.data, poi.len);
        int tight = poi.len && (poi.data[poi.len - 1] == '*' || poi.data[poi.len - 1] == '&');
        if (!tight) buf_ch(&base, ' ');
        buf_ch(&base, affinity ? '&' : '*');
        if (pconst || pcv) buf_lit(&base, " const");
        if (pvol || pcv) buf_lit(&base, " volatile");
        free(poi.data);
    } else if (c == 'Y') {
        m->pos++;
        uint64_t rank = 0, dims[16];
        int neg = 0;
        if (!ms_number(m, &rank, &neg) || neg || rank == 0 || rank > 16)
            return 0;
        for (uint64_t i = 0; i < rank; ++i) {
            if (!ms_number(m, &dims[i], &neg) || neg) return 0;
        }
        if (m->s[m->pos] == '$' && m->pos + 3 < m->len
            && memcmp(m->s + m->pos, "$$C", 3) == 0) {
            m->pos += 3;
            int q = ms_peek(m);
            if (q == 'A' || q == 'B' || q == 'C' || q == 'D' || q == 'Q'
                || q == 'R' || q == 'S' || q == 'T')
                m->pos++;
        }
        Buf elem = {0};
        if (!ms_type(m, &elem, depth + 1, 0)) { free(elem.data); return 0; }
        buf_put(&base, elem.data, elem.len);
        free(elem.data);
        for (uint64_t i = 0; i < rank; ++i) {
            buf_ch(&base, '[');
            buf_dec(&base, dims[i]);
            buf_ch(&base, ']');
        }
    } else if (c == 'T' || c == 'U' || c == 'V' || c == 'W') {
        m->pos++;
        if (c == 'W' && !ms_eat(m, '4')) return 0;
        const char *tag = c == 'T' ? "union" : c == 'U' ? "struct"
                        : c == 'V' ? "class" : "enum";
        char comp[16][96];
        char leaf[96];
        size_t leaf_len = 0;
        if (ms_peek(m) == '?') return 0;
        if (ms_peek(m) >= '0' && ms_peek(m) <= '9') {
            if (!ms_backref(m, leaf, sizeof leaf, &leaf_len)) return 0;
            if (!ms_eat(m, '@')) return 0;
        } else {
            if (!ms_simple_component(m, leaf, sizeof leaf, &leaf_len)) return 0;
            ms_memorize(m, leaf, leaf_len);
            int nc = 0;
            while (m->pos < m->len && m->s[m->pos] != '@') {
                if (nc >= 16) return 0;
                if (ms_peek(m) >= '0' && ms_peek(m) <= '9') {
                    if (!ms_backref(m, comp[nc], sizeof comp[0], NULL)) return 0;
                    if (!ms_eat(m, '@')) return 0;
                } else {
                    if (!ms_simple_component(m, comp[nc], sizeof comp[0], NULL))
                        return 0;
                    ms_memorize(m, comp[nc], strlen(comp[nc]));
                }
                nc++;
            }
            if (!ms_eat(m, '@')) return 0;
            buf_lit(&base, tag);
            buf_ch(&base, ' ');
            for (int i = nc - 1; i >= 0; --i) {
                buf_lit(&base, comp[i]);
                buf_lit(&base, "::");
            }
            buf_put(&base, (const uint8_t *)leaf, leaf_len);
            goto ms_tag_done;
        }
        buf_lit(&base, tag);
        buf_ch(&base, ' ');
        buf_put(&base, (const uint8_t *)leaf, leaf_len);
    ms_tag_done:;
    } else {
        (void)mangle_quals;
        int is_void = 0;
        size_t save = m->pos;
        if (m->pos + 3 <= m->len && memcmp(m->s + m->pos, "$$T", 3) == 0) {
            m->pos += 3;
            buf_lit(&base, "nullptr_t");
        } else {
            const char *prim = ms_primitive(m, &is_void);
            if (!prim) {
                m->pos = save;
                return 0;
            }
            buf_lit(&base, prim);
        }
    }
    if (q_const) buf_lit(&base, " const");
    if (q_vol) buf_lit(&base, " volatile");
    buf_put(out, base.data ? base.data : (const uint8_t *)"", base.len);
    free(base.data);
    return !m->err;
}

static int ms_type_dispatch(MsCtx *m, Buf *out, int depth, int mq)
{
    size_t save = m->pos;
    Buf base = {0};
    if (!ms_type(m, &base, depth, mq)) {
        m->pos = save;
        free(base.data);
        return 0;
    }
    buf_put(out, base.data, base.len);
    free(base.data);
    return 1;
}

/* Correct primitive parser wrapper: consume one primitive token. */
static int ms_type_inner(MsCtx *m, Buf *out, int depth, int mangle_quals)
{
    return ms_type_dispatch(m, out, depth, mangle_quals);
}

typedef struct {
    int access; /* 0 global, 1 private, 2 protected, 3 public */
    int is_static;
    int is_virtual;
} MsFuncClass;

static int ms_function_class(MsCtx *m, MsFuncClass *fc)
{
    memset(fc, 0, sizeof *fc);
    if (m->pos >= m->len) return 0;
    int c = m->s[m->pos++];
    switch (c) {
    case 'Y': case 'Z': fc->access = 0; return 1;
    case 'Q': case 'R': fc->access = 3; return 1;
    case 'S': case 'T': fc->access = 3; fc->is_static = 1; return 1;
    case 'U': case 'V': fc->access = 3; fc->is_virtual = 1; return 1;
    case 'I': case 'J': fc->access = 2; return 1;
    case 'K': case 'L': fc->access = 2; fc->is_static = 1; return 1;
    case 'M': case 'N': fc->access = 2; fc->is_virtual = 1; return 1;
    case 'A': case 'B': fc->access = 1; return 1;
    case 'C': case 'D': fc->access = 1; fc->is_static = 1; return 1;
    case 'E': case 'F': fc->access = 1; fc->is_virtual = 1; return 1;
    default: return 0;
    }
}

static const char *ms_callconv(MsCtx *m)
{
    if (m->pos >= m->len) return NULL;
    int c = m->s[m->pos++];
    switch (c) {
    case 'A': case 'B': return "__cdecl";
    case 'C': case 'D': return "__pascal";
    case 'E': case 'F': return "__thiscall";
    case 'G': case 'H': return "__stdcall";
    case 'I': case 'J': return "__fastcall";
    case 'M': case 'N': return "__clrcall";
    case 'O': case 'P': return "__eabi";
    case 'Q': return "__vectorcall";
    default: return NULL;
    }
}

static int msvc_demangle(const uint8_t *src, size_t len, Buf *out)
{
    if (!src || len < 4 || src[0] != '?')
        return 0;
    MsCtx m;
    memset(&m, 0, sizeof m);
    m.s = src;
    m.len = len;
    m.pos = 1;
    MsName nm;
    if (!ms_qualified_name(&m, &nm))
        return 0;
    if (m.pos >= m.len)
        return 0;
    Buf tmp = {0};
    /* Data symbol encoding starts with storage class 0..4. */
    if (m.s[m.pos] >= '0' && m.s[m.pos] <= '4') {
        int sc = m.s[m.pos++] - '0';
        Buf ty = {0};
        if (!ms_type_inner(&m, &ty, 0, 0)) {
            free(ty.data);
            return 0;
        }
        /* Optional trailing cvr qualifiers on the variable type. */
        int qc = 0, qv = 0;
        int q = ms_peek(&m);
        if (q == 'B') { qc = 1; m.pos++; }
        else if (q == 'C') { qv = 1; m.pos++; }
        else if (q == 'D') { qc = qv = 1; m.pos++; }
        else if (q == 'A') m.pos++;
        if (m.pos != m.len) { free(ty.data); return 0; }
        if (sc == 0) buf_lit(&tmp, "private: static ");
        else if (sc == 1) buf_lit(&tmp, "protected: static ");
        else if (sc == 2) buf_lit(&tmp, "public: static ");
        else if (sc == 4) buf_lit(&tmp, "static ");
        buf_put(&tmp, ty.data, ty.len);
        if (qc) buf_lit(&tmp, " const");
        if (qv) buf_lit(&tmp, " volatile");
        buf_ch(&tmp, ' ');
        ms_append_name(&tmp, &nm);
        free(ty.data);
        if (m.err || tmp.failed) { free(tmp.data); return 0; }
        buf_put(out, tmp.data, tmp.len);
        free(tmp.data);
        return 1;
    }
    MsFuncClass fc;
    if (!ms_function_class(&m, &fc))
        return 0;
    int cv_const = 0, cv_vol = 0;
    if (fc.access && !fc.is_static) {
        while (m.pos < m.len
               && (m.s[m.pos] == 'E' || m.s[m.pos] == 'I' || m.s[m.pos] == 'F'))
            m.pos++;
        if (ms_eat(&m, 'G')) { /* lvalue ref qualifier */ }
        else if (ms_eat(&m, 'H')) { /* rvalue ref qualifier */ }
        int q = ms_peek(&m);
        if (q == 'A' || q == 'Q') m.pos++;
        else if (q == 'B' || q == 'R') { cv_const = 1; m.pos++; }
        else if (q == 'C' || q == 'S') { cv_vol = 1; m.pos++; }
        else if (q == 'D' || q == 'T') { cv_const = cv_vol = 1; m.pos++; }
        else return 0;
    }
    const char *cc = ms_callconv(&m);
    if (!cc) return 0;
    int structor = 0;
    Buf ret = {0};
    if (ms_eat(&m, '@')) {
        structor = 1;
    } else {
        if (!ms_type_inner(&m, &ret, 0, 0)) return 0;
    }
    Buf params = {0};
    if (ms_eat(&m, 'X')) {
        buf_lit(&params, "void");
    } else {
        int first = 1, variadic = 0;
        while (m.pos < m.len && ms_peek(&m) != 'Z' && ms_peek(&m) != '@') {
            if (!first) buf_lit(&params, ", ");
            first = 0;
            if (!ms_type_inner(&m, &params, 0, 0)) return 0;
        }
        if (ms_eat(&m, '@')) {
            /* normal terminator */
        } else if (ms_eat(&m, 'Z')) {
            variadic = 1;
        } else {
            return 0;
        }
        if (variadic) {
            if (!first) buf_lit(&params, ", ");
            buf_lit(&params, "...");
        }
    }
    if (ms_peek(&m) == 'Z') m.pos++;
    else if (m.pos + 2 <= m.len && m.s[m.pos] == '_' && m.s[m.pos + 1] == 'E')
        m.pos += 2;
    else return 0;
    if (m.pos != m.len) return 0;
    if (fc.access == 3) buf_lit(&tmp, "public: ");
    else if (fc.access == 2) buf_lit(&tmp, "protected: ");
    else if (fc.access == 1) buf_lit(&tmp, "private: ");
    if (fc.is_virtual) buf_lit(&tmp, "virtual ");
    if (fc.is_static) buf_lit(&tmp, "static ");
    if (!structor) {
        buf_put(&tmp, ret.data, ret.len);
        buf_ch(&tmp, ' ');
    }
    buf_lit(&tmp, cc);
    buf_ch(&tmp, ' ');
    ms_append_name(&tmp, &nm);
    buf_ch(&tmp, '(');
    buf_put(&tmp, params.data, params.len);
    buf_ch(&tmp, ')');
    if (cv_const) buf_lit(&tmp, " const");
    if (cv_vol) buf_lit(&tmp, " volatile");
    if (tmp.failed || m.err) {
        free(ret.data); free(params.data); free(tmp.data);
        return 0;
    }
    buf_put(out, tmp.data, tmp.len);
    free(ret.data); free(params.data); free(tmp.data);
    return 1;
}
