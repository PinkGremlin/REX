/* JVM class-file bytecode analysis. */

typedef struct {
    uint8_t tag;
    uint16_t a, b;
    const uint8_t *utf;
    size_t utflen;
    uint32_t u32;
    uint64_t u64;
} BcJcCp;

typedef struct {
    uint16_t access, name_idx, desc_idx;
    uint32_t code_off, code_len;
    uint16_t max_stack, max_locals, exc_count;
    size_t exc_off;
    int has_code;
} BcJcMethod;

typedef struct {
    const uint8_t *map;
    size_t sz;
    uint16_t cp_count;
    BcJcCp *cp;
    uint16_t access, this_cls, super_cls;
    const uint8_t *this_name;
    size_t this_name_len;
    uint16_t methods_count;
    BcJcMethod *methods;
    uint16_t n_methods;
    int methods_truncated;
} BcJc;

static void bc_jc_free(BcJc *jc)
{
    if (!jc) return;
    free(jc->cp);
    free(jc->methods);
    memset(jc, 0, sizeof *jc);
}

static int bc_jc_valid_utf(const BcJc *jc, uint16_t idx)
{
    return idx != 0 && idx < jc->cp_count && jc->cp[idx].tag == 1;
}

static const uint8_t *bc_jc_utf(const BcJc *jc, uint16_t idx, size_t *len)
{
    if (bc_jc_valid_utf(jc, idx)) {
        if (len) *len = jc->cp[idx].utflen;
        return jc->cp[idx].utf;
    }
    if (len) *len = 0;
    return NULL;
}

static int bc_jc_parse(const uint8_t *map, size_t sz, BcJc *jc)
{
    memset(jc, 0, sizeof *jc);
    if (sz < 24 || map[0] != 0xca || map[1] != 0xfe || map[2] != 0xba
        || map[3] != 0xbe)
        return 0;
    uint16_t cp_count = fmt_rd16be(map + 8);
    if (cp_count < 1 || cp_count > 65535)
        return 0;
    BcJcCp *cp = calloc(cp_count, sizeof *cp);
    if (!cp)
        return 0;
    size_t pos = 10;
    for (uint16_t i = 1; i < cp_count; ++i) {
        if (pos >= sz) { free(cp); return 0; }
        uint8_t tag = map[pos++];
        cp[i].tag = tag;
        switch (tag) {
        case 1: {
            if (pos + 2 > sz) { free(cp); return 0; }
            uint16_t l = fmt_rd16be(map + pos);
            pos += 2;
            if (pos + l > sz) { free(cp); return 0; }
            cp[i].utf = map + pos;
            cp[i].utflen = l;
            pos += l;
            break;
        }
        case 3: case 4:
            if (pos + 4 > sz) { free(cp); return 0; }
            cp[i].u32 = fmt_rd32be(map + pos);
            pos += 4;
            break;
        case 5: case 6:
            if (pos + 8 > sz) { free(cp); return 0; }
            cp[i].u64 = fmt_rd64be(map + pos);
            pos += 8;
            if (i + 1 < cp_count) i++;
            break;
        case 7: case 8: case 16: case 19: case 20:
            if (pos + 2 > sz) { free(cp); return 0; }
            cp[i].a = fmt_rd16be(map + pos);
            pos += 2;
            break;
        case 9: case 10: case 11: case 12: case 17: case 18:
            if (pos + 4 > sz) { free(cp); return 0; }
            cp[i].a = fmt_rd16be(map + pos);
            cp[i].b = fmt_rd16be(map + pos + 2);
            pos += 4;
            break;
        case 15:
            if (pos + 3 > sz) { free(cp); return 0; }
            cp[i].b = map[pos];
            cp[i].a = fmt_rd16be(map + pos + 1);
            pos += 3;
            break;
        default:
            free(cp);
            return 0;
        }
    }
    if (pos + 8 > sz) { free(cp); return 0; }
    jc->map = map;
    jc->sz = sz;
    jc->cp_count = cp_count;
    jc->cp = cp;
    jc->access = fmt_rd16be(map + pos);
    jc->this_cls = fmt_rd16be(map + pos + 2);
    jc->super_cls = fmt_rd16be(map + pos + 4);
    uint16_t ifaces = fmt_rd16be(map + pos + 6);
    pos += 8;
    if (pos + (size_t)ifaces * 2 > sz) { bc_jc_free(jc); return 0; }
    pos += (size_t)ifaces * 2;
    if (jc->this_cls < cp_count && cp[jc->this_cls].tag == 7) {
        uint16_t ni = cp[jc->this_cls].a;
        jc->this_name = bc_jc_utf(jc, ni, &jc->this_name_len);
    }
    if (pos + 2 > sz) { bc_jc_free(jc); return 0; }
    uint16_t nf = fmt_rd16be(map + pos);
    pos += 2;
    for (uint16_t i = 0; i < nf; ++i) {
        if (pos + 8 > sz) { bc_jc_free(jc); return 0; }
        uint16_t nac = fmt_rd16be(map + pos + 6);
        pos += 8;
        for (uint16_t a = 0; a < nac; ++a) {
            if (pos + 6 > sz) { bc_jc_free(jc); return 0; }
            uint32_t alen = fmt_rd32be(map + pos + 2);
            pos += 6;
            if (alen > sz - pos) { bc_jc_free(jc); return 0; }
            pos += alen;
        }
    }
    if (pos + 2 > sz) { bc_jc_free(jc); return 0; }
    uint16_t nm = fmt_rd16be(map + pos);
    jc->methods_count = nm;
    pos += 2;
    uint16_t cap = nm > 4096 ? 4096 : nm;
    jc->methods = calloc(cap ? cap : 1, sizeof *jc->methods);
    if (!jc->methods) { bc_jc_free(jc); return 0; }
    uint16_t parsed = 0;
    for (uint16_t i = 0; i < nm && parsed < cap; ++i) {
        if (pos + 8 > sz) { jc->methods_truncated = 1; break; }
        uint16_t ma = fmt_rd16be(map + pos);
        uint16_t mni = fmt_rd16be(map + pos + 2);
        uint16_t mdi = fmt_rd16be(map + pos + 4);
        uint16_t nac = fmt_rd16be(map + pos + 6);
        pos += 8;
        BcJcMethod *bm = &jc->methods[parsed];
        memset(bm, 0, sizeof *bm);
        bm->access = ma;
        bm->name_idx = mni;
        bm->desc_idx = mdi;
        int bad_attr = 0;
        for (uint16_t a = 0; a < nac; ++a) {
            if (pos + 6 > sz) { bad_attr = 1; break; }
            uint16_t ani = fmt_rd16be(map + pos);
            uint32_t alen = fmt_rd32be(map + pos + 2);
            size_t data_off = pos + 6;
            pos = data_off + alen;
            if (alen > sz - data_off) { bad_attr = 1; pos = sz; break; }
            if (bc_jc_valid_utf(jc, ani) && jc->cp[ani].utflen == 4
                && memcmp(jc->cp[ani].utf, "Code", 4) == 0
                && alen >= 8 && !bm->has_code) {
                uint16_t mstack = fmt_rd16be(map + data_off);
                uint16_t mloc = fmt_rd16be(map + data_off + 2);
                uint32_t clen = fmt_rd32be(map + data_off + 4);
                if ((uint64_t)clen <= (uint64_t)alen - 8) {
                    bm->has_code = 1;
                    bm->max_stack = mstack;
                    bm->max_locals = mloc;
                    bm->code_len = clen;
                    bm->code_off = (uint32_t)(data_off + 8);
                    uint64_t exc_after = (uint64_t)data_off + 8 + clen + 2;
                    if (alen >= 10 + (uint64_t)clen && exc_after <= sz) {
                        uint16_t ec = fmt_rd16be(map + data_off + 8 + clen);
                        if (ec <= 64 && 10 + (uint64_t)clen + (uint64_t)ec * 8 <= alen) {
                            bm->exc_count = ec;
                            bm->exc_off = (size_t)exc_after;
                        }
                    }
                }
            }
        }
        if (bad_attr) {
            jc->methods_truncated = 1;
            break;
        }
        parsed++;
    }
    jc->n_methods = parsed;
    if (parsed < jc->methods_count)
        jc->methods_truncated = 1;
    return 1;
}

static void bc_jc_emit_method(Buf *out, const BcJc *jc, const BcJcMethod *m,
                              uint64_t index)
{
    buf_ch(out, '{');
    int xf = 1;
    buf_dec_field(out, "index", index, &xf);
    size_t nlen = 0, dlen = 0;
    const uint8_t *nm = bc_jc_utf(jc, m->name_idx, &nlen);
    const uint8_t *ds = bc_jc_utf(jc, m->desc_idx, &dlen);
    buf_str_field(out, "name", nm ? nm : (const uint8_t *)"", nlen, &xf);
    buf_str_field(out, "descriptor", ds ? ds : (const uint8_t *)"", dlen, &xf);
    Buf q = {0};
    if (jc->this_name) {
        buf_put(&q, jc->this_name, jc->this_name_len);
        buf_ch(&q, '.');
    }
    if (nm) buf_put(&q, nm, nlen);
    if (ds) buf_put(&q, ds, dlen);
    buf_str_field(out, "qualified", q.data ? q.data : (const uint8_t *)"", q.len, &xf);
    free(q.data);
    buf_hex_field(out, "access_flags", m->access, &xf);
    buf_bool_field(out, "has_code", m->has_code, &xf);
    if (m->has_code) {
        buf_hex_field(out, "code_offset", m->code_off, &xf);
        buf_hex_field(out, "code_size", m->code_len, &xf);
        buf_dec_field(out, "max_stack", m->max_stack, &xf);
        buf_dec_field(out, "max_locals", m->max_locals, &xf);
    }
    buf_ch(out, '}');
}

static int bc_jc_method_matches(const BcJc *jc, const BcJcMethod *m,
                                const uint8_t *sel, size_t sel_len, int *exact)
{
    *exact = 0;
    size_t nlen = 0, dlen = 0;
    const uint8_t *name = bc_jc_utf(jc, m->name_idx, &nlen);
    const uint8_t *desc = bc_jc_utf(jc, m->desc_idx, &dlen);
    const uint8_t *cn = jc->this_name ? jc->this_name : (const uint8_t *)"";
    size_t clen = jc->this_name ? jc->this_name_len : 0;
    if (!name) { name = (const uint8_t *)""; nlen = 0; }
    if (!desc) { desc = (const uint8_t *)""; dlen = 0; }
    Buf q = {0}, nd = {0};
    if (clen) { buf_put(&q, cn, clen); buf_ch(&q, '.'); }
    buf_put(&q, name, nlen);
    size_t base_len = q.len;
    buf_put(&q, desc, dlen);
    buf_put(&nd, name, nlen);
    buf_put(&nd, desc, dlen);
    int match = 0;
    if (q.len == sel_len && sel_len && memcmp(q.data, sel, sel_len) == 0) {
        *exact = 1; match = 1;
    }
    if (!match && nd.len == sel_len && memcmp(nd.data, sel, sel_len) == 0) {
        *exact = 1; match = 1;
    }
    if (!match && base_len == sel_len && memcmp(q.data, sel, sel_len) == 0) {
        *exact = 1; match = 1;
    }
    if (!match && nlen + dlen == sel_len && memcmp(nd.data, sel, sel_len) == 0) {
        *exact = 1; match = 1;
    }
    free(nd.data);
    if (!match && nlen == sel_len && memcmp(name, sel, sel_len) == 0) {
        *exact = 1; match = 1;
    }
    if (!match && bc_filter_match(q.data, q.len, sel, sel_len))
        match = 1;
    if (!match && bc_filter_match(desc, dlen, sel, sel_len))
        match = 1;
    free(q.data);
    return match;
}

static void bc_jc_class_text(const BcJc *jc, uint16_t idx, Buf *o)
{
    if (idx < jc->cp_count && jc->cp[idx].tag == 7) {
        size_t nl = 0;
        const uint8_t *nm = bc_jc_utf(jc, jc->cp[idx].a, &nl);
        if (nm) { buf_put(o, nm, nl); return; }
    }
    buf_lit(o, "class?");
}

static void bc_jc_member_text(const BcJc *jc, uint16_t nat_idx, Buf *o)
{
    if (nat_idx < jc->cp_count && jc->cp[nat_idx].tag == 12) {
        size_t nl = 0, dl = 0;
        const uint8_t *nm = bc_jc_utf(jc, jc->cp[nat_idx].a, &nl);
        const uint8_t *ds = bc_jc_utf(jc, jc->cp[nat_idx].b, &dl);
        if (nm) buf_put(o, nm, nl); else buf_lit(o, "?");
        if (ds) buf_put(o, ds, dl);
        return;
    }
    buf_lit(o, "?");
}

static void bc_jc_ref_text(const BcJc *jc, uint16_t idx, int for_field, Buf *o)
{
    if (idx >= jc->cp_count) { buf_lit(o, "cp?"); return; }
    const BcJcCp *e = &jc->cp[idx];
    switch (e->tag) {
    case 9: {
        bc_jc_class_text(jc, e->a, o);
        buf_ch(o, '.');
        if (e->b < jc->cp_count && jc->cp[e->b].tag == 12) {
            size_t nl = 0, dl = 0;
            const uint8_t *nm = bc_jc_utf(jc, jc->cp[e->b].a, &nl);
            const uint8_t *ds = bc_jc_utf(jc, jc->cp[e->b].b, &dl);
            if (nm) buf_put(o, nm, nl); else buf_lit(o, "?");
            if (ds) { buf_ch(o, for_field ? ':' : ' '); buf_put(o, ds, dl); }
        }
        break;
    }
    case 10:
    case 11:
        bc_jc_class_text(jc, e->a, o);
        buf_ch(o, '.');
        bc_jc_member_text(jc, e->b, o);
        break;
    case 18:
        bc_jc_member_text(jc, e->b, o);
        break;
    default:
        buf_lit(o, "ref?");
        break;
    }
}

static void bc_jc_cp_text(const BcJc *jc, uint16_t idx, Buf *o)
{
    if (idx >= jc->cp_count) { buf_lit(o, "cp?"); return; }
    const BcJcCp *e = &jc->cp[idx];
    switch (e->tag) {
    case 1: buf_put(o, e->utf, e->utflen); break;
    case 3: buf_i64(o, (int32_t)e->u32); break;
    case 4: {
        float f; memcpy(&f, &e->u32, 4);
        char tmp[32]; snprintf(tmp, sizeof tmp, "%g", (double)f);
        buf_lit(o, tmp);
        break;
    }
    case 5: {
        char tmp[32]; snprintf(tmp, sizeof tmp, "%lldL", (long long)e->u64);
        buf_lit(o, tmp);
        break;
    }
    case 6: {
        double d; memcpy(&d, &e->u64, 8);
        char tmp[40]; snprintf(tmp, sizeof tmp, "%g", d);
        buf_lit(o, tmp);
        break;
    }
    case 7: bc_jc_class_text(jc, idx, o); break;
    case 8:
        if (e->a < jc->cp_count && jc->cp[e->a].tag == 1)
            bc_put_quoted(o, jc->cp[e->a].utf, jc->cp[e->a].utflen);
        else buf_lit(o, "string?");
        break;
    case 9:
    case 10:
    case 11:
    case 18:
        bc_jc_ref_text(jc, idx, 0, o);
        break;
    case 12: bc_jc_member_text(jc, idx, o); break;
    case 15:
        if (e->a < jc->cp_count && (jc->cp[e->a].tag == 9
            || jc->cp[e->a].tag == 10 || jc->cp[e->a].tag == 11))
            bc_jc_ref_text(jc, e->a, jc->cp[e->a].tag == 9, o);
        else buf_lit(o, "methodhandle");
        break;
    case 16:
        if (bc_jc_valid_utf(jc, e->a))
            buf_put(o, jc->cp[e->a].utf, jc->cp[e->a].utflen);
        else buf_lit(o, "methodtype");
        break;
    case 17:
        if (e->b < jc->cp_count && jc->cp[e->b].tag == 12)
            bc_jc_member_text(jc, e->b, o);
        else buf_lit(o, "dynamic");
        break;
    default: buf_lit(o, "cp?"); break;
    }
}

static int bc_jc_field_ref(const BcJc *jc, uint16_t idx, Buf *cls,
                           const uint8_t **name, size_t *nlen,
                           const uint8_t **desc, size_t *dlen)
{
    if (idx >= jc->cp_count || jc->cp[idx].tag != 9)
        return 0;
    const BcJcCp *e = &jc->cp[idx];
    if (e->b >= jc->cp_count || jc->cp[e->b].tag != 12)
        return 0;
    const BcJcCp *nat = &jc->cp[e->b];
    const uint8_t *nm = bc_jc_utf(jc, nat->a, nlen);
    const uint8_t *ds = bc_jc_utf(jc, nat->b, dlen);
    if (!nm || !ds)
        return 0;
    *name = nm; *desc = ds;
    if (cls) {
        buf_reset(cls);
        bc_jc_class_text(jc, e->a, cls);
    }
    return 1;
}

static int bc_jc_method_ref(const BcJc *jc, uint16_t idx, Buf *cls,
                            const uint8_t **name, size_t *nlen,
                            const uint8_t **desc, size_t *dlen)
{
    if (idx >= jc->cp_count)
        return 0;
    const BcJcCp *e = &jc->cp[idx];
    if (e->tag == 18) {
        if (e->b >= jc->cp_count || jc->cp[e->b].tag != 12)
            return 0;
        const BcJcCp *nat = &jc->cp[e->b];
        const uint8_t *nm = bc_jc_utf(jc, nat->a, nlen);
        const uint8_t *ds = bc_jc_utf(jc, nat->b, dlen);
        if (!nm || !ds) return 0;
        *name = nm; *desc = ds;
        if (cls) buf_reset(cls);
        return 1;
    }
    if (e->tag != 10 && e->tag != 11)
        return 0;
    if (e->b >= jc->cp_count || jc->cp[e->b].tag != 12)
        return 0;
    const BcJcCp *nat = &jc->cp[e->b];
    const uint8_t *nm = bc_jc_utf(jc, nat->a, nlen);
    const uint8_t *ds = bc_jc_utf(jc, nat->b, dlen);
    if (!nm || !ds) return 0;
    *name = nm; *desc = ds;
    if (cls) {
        buf_reset(cls);
        bc_jc_class_text(jc, e->a, cls);
    }
    return 1;
}

enum {
    JVF_NONE = 0, JVF_I8, JVF_I16, JVF_CP1, JVF_CP2, JVF_LOCAL1,
    JVF_IINC, JVF_BR2, JVF_BR4, JVF_NEWARRAY, JVF_INVOKEIF,
    JVF_INVOKEDYN, JVF_MULTIANEW, JVF_WIDE, JVF_TABLESWITCH, JVF_LOOKUPSWITCH,
};

typedef struct {
    const char *mn;
    uint8_t fmt;
} BcJvmOp;

static const BcJvmOp bc_jvm_ops[202] = {
    [0] = {"nop", JVF_NONE}, [1] = {"aconst_null", JVF_NONE},
    [2] = {"iconst_m1", JVF_NONE}, [3] = {"iconst_0", JVF_NONE},
    [4] = {"iconst_1", JVF_NONE}, [5] = {"iconst_2", JVF_NONE},
    [6] = {"iconst_3", JVF_NONE}, [7] = {"iconst_4", JVF_NONE},
    [8] = {"iconst_5", JVF_NONE}, [9] = {"lconst_0", JVF_NONE},
    [10] = {"lconst_1", JVF_NONE}, [11] = {"fconst_0", JVF_NONE},
    [12] = {"fconst_1", JVF_NONE}, [13] = {"fconst_2", JVF_NONE},
    [14] = {"dconst_0", JVF_NONE}, [15] = {"dconst_1", JVF_NONE},
    [16] = {"bipush", JVF_I8}, [17] = {"sipush", JVF_I16},
    [18] = {"ldc", JVF_CP1}, [19] = {"ldc_w", JVF_CP2},
    [20] = {"ldc2_w", JVF_CP2},
    [21] = {"iload", JVF_LOCAL1}, [22] = {"lload", JVF_LOCAL1},
    [23] = {"fload", JVF_LOCAL1}, [24] = {"dload", JVF_LOCAL1},
    [25] = {"aload", JVF_LOCAL1},
    [26] = {"iload_0", JVF_NONE}, [27] = {"iload_1", JVF_NONE},
    [28] = {"iload_2", JVF_NONE}, [29] = {"iload_3", JVF_NONE},
    [30] = {"lload_0", JVF_NONE}, [31] = {"lload_1", JVF_NONE},
    [32] = {"lload_2", JVF_NONE}, [33] = {"lload_3", JVF_NONE},
    [34] = {"fload_0", JVF_NONE}, [35] = {"fload_1", JVF_NONE},
    [36] = {"fload_2", JVF_NONE}, [37] = {"fload_3", JVF_NONE},
    [38] = {"dload_0", JVF_NONE}, [39] = {"dload_1", JVF_NONE},
    [40] = {"dload_2", JVF_NONE}, [41] = {"dload_3", JVF_NONE},
    [42] = {"aload_0", JVF_NONE}, [43] = {"aload_1", JVF_NONE},
    [44] = {"aload_2", JVF_NONE}, [45] = {"aload_3", JVF_NONE},
    [46] = {"iaload", JVF_NONE}, [47] = {"laload", JVF_NONE},
    [48] = {"faload", JVF_NONE}, [49] = {"daload", JVF_NONE},
    [50] = {"aaload", JVF_NONE}, [51] = {"baload", JVF_NONE},
    [52] = {"caload", JVF_NONE}, [53] = {"saload", JVF_NONE},
    [54] = {"istore", JVF_LOCAL1}, [55] = {"lstore", JVF_LOCAL1},
    [56] = {"fstore", JVF_LOCAL1}, [57] = {"dstore", JVF_LOCAL1},
    [58] = {"astore", JVF_LOCAL1},
    [59] = {"istore_0", JVF_NONE}, [60] = {"istore_1", JVF_NONE},
    [61] = {"istore_2", JVF_NONE}, [62] = {"istore_3", JVF_NONE},
    [63] = {"lstore_0", JVF_NONE}, [64] = {"lstore_1", JVF_NONE},
    [65] = {"lstore_2", JVF_NONE}, [66] = {"lstore_3", JVF_NONE},
    [67] = {"fstore_0", JVF_NONE}, [68] = {"fstore_1", JVF_NONE},
    [69] = {"fstore_2", JVF_NONE}, [70] = {"fstore_3", JVF_NONE},
    [71] = {"dstore_0", JVF_NONE}, [72] = {"dstore_1", JVF_NONE},
    [73] = {"dstore_2", JVF_NONE}, [74] = {"dstore_3", JVF_NONE},
    [75] = {"astore_0", JVF_NONE}, [76] = {"astore_1", JVF_NONE},
    [77] = {"astore_2", JVF_NONE}, [78] = {"astore_3", JVF_NONE},
    [79] = {"iastore", JVF_NONE}, [80] = {"lastore", JVF_NONE},
    [81] = {"fastore", JVF_NONE}, [82] = {"dastore", JVF_NONE},
    [83] = {"aastore", JVF_NONE}, [84] = {"bastore", JVF_NONE},
    [85] = {"castore", JVF_NONE}, [86] = {"sastore", JVF_NONE},
    [87] = {"pop", JVF_NONE}, [88] = {"pop2", JVF_NONE},
    [89] = {"dup", JVF_NONE}, [90] = {"dup_x1", JVF_NONE},
    [91] = {"dup_x2", JVF_NONE}, [92] = {"dup2", JVF_NONE},
    [93] = {"dup2_x1", JVF_NONE}, [94] = {"dup2_x2", JVF_NONE},
    [95] = {"swap", JVF_NONE},
    [96] = {"iadd", JVF_NONE}, [97] = {"ladd", JVF_NONE},
    [98] = {"fadd", JVF_NONE}, [99] = {"dadd", JVF_NONE},
    [100] = {"isub", JVF_NONE}, [101] = {"lsub", JVF_NONE},
    [102] = {"fsub", JVF_NONE}, [103] = {"dsub", JVF_NONE},
    [104] = {"imul", JVF_NONE}, [105] = {"lmul", JVF_NONE},
    [106] = {"fmul", JVF_NONE}, [107] = {"dmul", JVF_NONE},
    [108] = {"idiv", JVF_NONE}, [109] = {"ldiv", JVF_NONE},
    [110] = {"fdiv", JVF_NONE}, [111] = {"ddiv", JVF_NONE},
    [112] = {"irem", JVF_NONE}, [113] = {"lrem", JVF_NONE},
    [114] = {"frem", JVF_NONE}, [115] = {"drem", JVF_NONE},
    [116] = {"ineg", JVF_NONE}, [117] = {"lneg", JVF_NONE},
    [118] = {"fneg", JVF_NONE}, [119] = {"dneg", JVF_NONE},
    [120] = {"ishl", JVF_NONE}, [121] = {"lshl", JVF_NONE},
    [122] = {"ishr", JVF_NONE}, [123] = {"lshr", JVF_NONE},
    [124] = {"iushr", JVF_NONE}, [125] = {"lushr", JVF_NONE},
    [126] = {"iand", JVF_NONE}, [127] = {"land", JVF_NONE},
    [128] = {"ior", JVF_NONE}, [129] = {"lor", JVF_NONE},
    [130] = {"ixor", JVF_NONE}, [131] = {"lxor", JVF_NONE},
    [132] = {"iinc", JVF_IINC},
    [133] = {"i2l", JVF_NONE}, [134] = {"i2f", JVF_NONE},
    [135] = {"i2d", JVF_NONE}, [136] = {"l2i", JVF_NONE},
    [137] = {"l2f", JVF_NONE}, [138] = {"l2d", JVF_NONE},
    [139] = {"f2i", JVF_NONE}, [140] = {"f2l", JVF_NONE},
    [141] = {"f2d", JVF_NONE}, [142] = {"d2i", JVF_NONE},
    [143] = {"d2l", JVF_NONE}, [144] = {"d2f", JVF_NONE},
    [145] = {"i2b", JVF_NONE}, [146] = {"i2c", JVF_NONE},
    [147] = {"i2s", JVF_NONE},
    [148] = {"lcmp", JVF_NONE}, [149] = {"fcmpl", JVF_NONE},
    [150] = {"fcmpg", JVF_NONE}, [151] = {"dcmpl", JVF_NONE},
    [152] = {"dcmpg", JVF_NONE},
    [153] = {"ifeq", JVF_BR2}, [154] = {"ifne", JVF_BR2},
    [155] = {"iflt", JVF_BR2}, [156] = {"ifge", JVF_BR2},
    [157] = {"ifgt", JVF_BR2}, [158] = {"ifle", JVF_BR2},
    [159] = {"if_icmpeq", JVF_BR2}, [160] = {"if_icmpne", JVF_BR2},
    [161] = {"if_icmplt", JVF_BR2}, [162] = {"if_icmpge", JVF_BR2},
    [163] = {"if_icmpgt", JVF_BR2}, [164] = {"if_icmple", JVF_BR2},
    [165] = {"if_acmpeq", JVF_BR2}, [166] = {"if_acmpne", JVF_BR2},
    [167] = {"goto", JVF_BR2}, [168] = {"jsr", JVF_BR2},
    [169] = {"ret", JVF_LOCAL1},
    [170] = {"tableswitch", JVF_TABLESWITCH},
    [171] = {"lookupswitch", JVF_LOOKUPSWITCH},
    [172] = {"ireturn", JVF_NONE}, [173] = {"lreturn", JVF_NONE},
    [174] = {"freturn", JVF_NONE}, [175] = {"dreturn", JVF_NONE},
    [176] = {"areturn", JVF_NONE}, [177] = {"return", JVF_NONE},
    [178] = {"getstatic", JVF_CP2}, [179] = {"putstatic", JVF_CP2},
    [180] = {"getfield", JVF_CP2}, [181] = {"putfield", JVF_CP2},
    [182] = {"invokevirtual", JVF_CP2}, [183] = {"invokespecial", JVF_CP2},
    [184] = {"invokestatic", JVF_CP2}, [185] = {"invokeinterface", JVF_INVOKEIF},
    [186] = {"invokedynamic", JVF_INVOKEDYN},
    [187] = {"new", JVF_CP2}, [188] = {"newarray", JVF_NEWARRAY},
    [189] = {"anewarray", JVF_CP2}, [190] = {"arraylength", JVF_NONE},
    [191] = {"athrow", JVF_NONE}, [192] = {"checkcast", JVF_CP2},
    [193] = {"instanceof", JVF_CP2}, [194] = {"monitorenter", JVF_NONE},
    [195] = {"monitorexit", JVF_NONE},
    [196] = {"wide", JVF_WIDE},
    [197] = {"multianewarray", JVF_MULTIANEW},
    [198] = {"ifnull", JVF_BR2}, [199] = {"ifnonnull", JVF_BR2},
    [200] = {"goto_w", JVF_BR4}, [201] = {"jsr_w", JVF_BR4},
};

static uint8_t bc_jvm_flow(uint8_t op)
{
    if ((op >= 153 && op <= 166) || op == 198 || op == 199)
        return BC_FLOW_COND;
    if (op == 167 || op == 200) return BC_FLOW_GOTO;
    if (op == 168 || op == 201) return BC_FLOW_CALL;
    if (op >= 172 && op <= 177) return BC_FLOW_RETURN;
    if (op == 191) return BC_FLOW_THROW;
    if (op == 169) return BC_FLOW_STOP;
    if (op == 170 || op == 171) return BC_FLOW_SWITCH;
    if (op == 168) return BC_FLOW_CALL;
    return BC_FLOW_NORMAL;
}

static int bc_jvm_decode(const BcJc *jc, const BcJcMethod *m, BcCode *bc)
{
    memset(bc, 0, sizeof *bc);
    if (!m->has_code || m->code_off > jc->sz || m->code_len > jc->sz - m->code_off)
        return 0;
    if (m->code_len > (1u << 20)) {
        bc->truncated = 1;
        bc->stop_reason = "code_limit";
        return 0;
    }
    const uint8_t *code = jc->map + m->code_off;
    size_t len = m->code_len;
    bc->code = code;
    bc->code_len = len;
    bc->max_stack = m->max_stack;
    bc->max_locals = m->max_locals;
    size_t off = 0;
    while (off < len) {
        uint8_t op = code[off];
        if (op >= 202) {
            bc->decode_errors++;
            bc->stop_reason = "invalid_opcode";
            break;
        }
        const BcJvmOp *jo = &bc_jvm_ops[op];
        uint32_t size = 0;
        int32_t target = -1;
        uint32_t sw_start = (uint32_t)bc->nsw;
        uint16_t sw_n = 0;
        int ok = 1;
        uint8_t inner_op = op;
        int wide = 0;
        switch (jo->fmt) {
        case JVF_NONE: size = 1; break;
        case JVF_I8: case JVF_CP1: case JVF_LOCAL1: case JVF_NEWARRAY:
            size = 2; break;
        case JVF_I16: case JVF_IINC: case JVF_CP2: case JVF_BR2:
            size = 3; break;
        case JVF_BR4: size = 5; break;
        case JVF_INVOKEIF: case JVF_INVOKEDYN: size = 5; break;
        case JVF_MULTIANEW: size = 4; break;
        case JVF_WIDE: {
            if (off + 2 > len) { bc->decode_errors++; bc->stop_reason = "truncated"; ok = 0; break; }
            uint8_t inner = code[off + 1];
            if (inner == 0xc4) { bc->decode_errors++; bc->stop_reason = "invalid_opcode"; ok = 0; break; }
            if (inner == 132) size = 6;
            else if ((inner >= 21 && inner <= 25) || (inner >= 54 && inner <= 58)
                     || inner == 169) size = 4;
            else { bc->decode_errors++; bc->stop_reason = "invalid_opcode"; ok = 0; break; }
            inner_op = inner;
            wide = 1;
            break;
        }
        case JVF_TABLESWITCH: case JVF_LOOKUPSWITCH: {
            size_t base = off + 1;
            base += (4 - (base & 3)) & 3;
            if (jo->fmt == JVF_TABLESWITCH) {
                if (base + 12 > len) { bc->decode_errors++; bc->stop_reason = "truncated"; ok = 0; break; }
                int32_t def = (int32_t)fmt_rd32be(code + base);
                int32_t low = (int32_t)fmt_rd32be(code + base + 4);
                int32_t high = (int32_t)fmt_rd32be(code + base + 8);
                if (low > high) { bc->decode_errors++; bc->stop_reason = "invalid_switch"; ok = 0; break; }
                uint64_t count = (uint64_t)((int64_t)high - (int64_t)low + 1);
                if (count > 4096 || base + 12 + count * 4 > len) {
                    bc->decode_errors++; bc->stop_reason = "invalid_switch"; ok = 0; break;
                }
                for (uint64_t k = 0; k < count; ++k) {
                    int32_t rel = (int32_t)fmt_rd32be(code + base + 12 + k * 4);
                    int64_t tgt = (int64_t)off + (int64_t)rel;
                    if (tgt > INT32_MAX) tgt = INT32_MAX;
                    if (tgt < INT32_MIN) tgt = INT32_MIN;
                    if (!bc_add_switch(bc, (int64_t)low + (int64_t)k, (int32_t)tgt)) { ok = 0; break; }
                }
                if (!ok) break;
                sw_n = (uint16_t)(bc->nsw - sw_start);
                size = (uint32_t)(base + 12 + count * 4 - off);
                int64_t dt = (int64_t)off + (int64_t)def;
                if (dt > INT32_MAX) dt = INT32_MAX;
                if (dt < INT32_MIN) dt = INT32_MIN;
                target = (int32_t)dt;
            } else {
                if (base + 8 > len) { bc->decode_errors++; bc->stop_reason = "truncated"; ok = 0; break; }
                int32_t def = (int32_t)fmt_rd32be(code + base);
                int32_t npairs = (int32_t)fmt_rd32be(code + base + 4);
                if (npairs < 0 || npairs > 4096
                    || base + 8 + (uint64_t)npairs * 8 > len) {
                    bc->decode_errors++; bc->stop_reason = "invalid_switch"; ok = 0; break;
                }
                for (int32_t k = 0; k < npairs; ++k) {
                    int32_t key = (int32_t)fmt_rd32be(code + base + 8 + (size_t)k * 8);
                    int32_t rel = (int32_t)fmt_rd32be(code + base + 12 + (size_t)k * 8);
                    int64_t tgt = (int64_t)off + (int64_t)rel;
                    if (tgt > INT32_MAX) tgt = INT32_MAX;
                    if (tgt < INT32_MIN) tgt = INT32_MIN;
                    if (!bc_add_switch(bc, key, (int32_t)tgt)) { ok = 0; break; }
                }
                if (!ok) break;
                sw_n = (uint16_t)(bc->nsw - sw_start);
                size = (uint32_t)(base + 8 + (size_t)npairs * 8 - off);
                int64_t dt = (int64_t)off + (int64_t)def;
                if (dt > INT32_MAX) dt = INT32_MAX;
                if (dt < INT32_MIN) dt = INT32_MIN;
                target = (int32_t)dt;
            }
            break;
        }
        default: ok = 0; break;
        }
        if (!ok) {
            bc->nsw = sw_start;
            break;
        }
        if (!size || off + size > len) {
            bc->nsw = sw_start;
            bc->decode_errors++;
            bc->stop_reason = "truncated";
            break;
        }
        BcInsn *in = bc_add_insn(bc);
        if (!in) {
            bc->nsw = sw_start;
            break;
        }
        in->off = (uint32_t)off;
        in->size = size;
        in->op = inner_op;
        in->target = -1;
        in->flow = bc_jvm_flow(inner_op);
        if (wide) in->flags |= BC_IFLAG_WIDE;
        if (wide) {
            in->a = fmt_rd16be(code + off + 2);
            if (inner_op == 132)
                in->imm = (int16_t)fmt_rd16be(code + off + 4);
        } else {
            switch (jo->fmt) {
            case JVF_I8: in->imm = (int8_t)code[off + 1]; break;
            case JVF_I16: in->imm = (int16_t)fmt_rd16be(code + off + 1); break;
            case JVF_CP1: in->a = code[off + 1]; break;
            case JVF_CP2: case JVF_LOCAL1:
                in->a = fmt_rd16be(code + off + 1); break;
            case JVF_IINC:
                in->a = code[off + 1];
                in->imm = (int8_t)code[off + 2];
                break;
            case JVF_BR2: {
                int32_t rel = (int16_t)fmt_rd16be(code + off + 1);
                int64_t t = (int64_t)off + (int64_t)rel;
                if (t > INT32_MAX) t = INT32_MAX;
                if (t < INT32_MIN) t = INT32_MIN;
                in->target = (int32_t)t;
                break;
            }
            case JVF_BR4: {
                int32_t rel = (int32_t)fmt_rd32be(code + off + 1);
                int64_t t = (int64_t)off + (int64_t)rel;
                if (t > INT32_MAX) t = INT32_MAX;
                if (t < INT32_MIN) t = INT32_MIN;
                in->target = (int32_t)t;
                break;
            }
            case JVF_NEWARRAY: in->a = code[off + 1]; break;
            case JVF_INVOKEIF:
                in->a = fmt_rd16be(code + off + 1);
                in->b = code[off + 3];
                break;
            case JVF_INVOKEDYN:
                in->a = fmt_rd16be(code + off + 1);
                break;
            case JVF_MULTIANEW:
                in->a = fmt_rd16be(code + off + 1);
                in->b = code[off + 3];
                break;
            case JVF_TABLESWITCH: case JVF_LOOKUPSWITCH:
                in->target = target;
                in->sw_off = sw_start;
                in->sw_n = sw_n;
                break;
            default: break;
            }
        }
        off += size;
    }
    if (!bc->stop_reason)
        bc->stop_reason = bc->truncated ? "instruction_limit" : "complete";
    if (m->exc_count && m->exc_off <= jc->sz
        && (uint64_t)m->exc_count * 8 <= jc->sz - m->exc_off) {
        const uint8_t *ep = jc->map + m->exc_off;
        for (uint16_t i = 0; i < m->exc_count; ++i) {
            uint32_t s = fmt_rd16be(ep + (size_t)i * 8);
            uint32_t e = fmt_rd16be(ep + (size_t)i * 8 + 2);
            uint32_t h = fmt_rd16be(ep + (size_t)i * 8 + 4);
            uint16_t ct = fmt_rd16be(ep + (size_t)i * 8 + 6);
            if (s > e || h >= m->code_len) continue;
            if (!bc_add_handler(bc, s, e, h, ct == 0 ? -1 : (int32_t)ct, ct == 0))
                break;
        }
    }
    return 1;
}

typedef struct {
    const BcJc *jc;
    const BcJcMethod *m;
} BcJvmCtx;

static void bc_jvm_format(void *ctx, const BcCode *bc, const BcInsn *in,
                          Buf *mn, Buf *ops)
{
    const BcJvmCtx *cx = ctx;
    const BcJc *jc = cx->jc;
    uint8_t op = in->op < 202 ? (uint8_t)in->op : 0;
    const BcJvmOp *jo = &bc_jvm_ops[op];
    buf_lit(mn, jo->mn);
    buf_reset(ops);
    uint8_t fmt = jo->fmt;
    if (in->flags & BC_IFLAG_WIDE)
        fmt = (op == 132) ? JVF_IINC : JVF_LOCAL1;
    switch (fmt) {
    case JVF_NONE:
        break;
    case JVF_I8: case JVF_I16:
        buf_i64(ops, in->imm);
        break;
    case JVF_CP1: case JVF_CP2:
        if (op >= 178 && op <= 181) {
            Buf cls = {0};
            const uint8_t *fn = NULL, *fd = NULL;
            size_t fnl = 0, fdl = 0;
            if (bc_jc_field_ref(jc, (uint16_t)in->a, &cls, &fn, &fnl, &fd, &fdl)) {
                buf_put(ops, cls.data ? cls.data : (const uint8_t *)"", cls.len);
                buf_ch(ops, '.');
                buf_put(ops, fn, fnl);
                buf_ch(ops, ':');
                buf_put(ops, fd, fdl);
                free(cls.data);
            } else {
                bc_jc_cp_text(jc, (uint16_t)in->a, ops);
            }
        } else {
            bc_jc_cp_text(jc, (uint16_t)in->a, ops);
        }
        break;
    case JVF_LOCAL1:
        buf_dec(ops, in->a);
        break;
    case JVF_IINC:
        buf_dec(ops, in->a);
        buf_lit(ops, ", ");
        buf_i64(ops, in->imm);
        break;
    case JVF_BR2: case JVF_BR4:
        bc_append_label(ops, in->target);
        break;
    case JVF_NEWARRAY: {
        static const char *const at[] = { "", "", "", "", "boolean", "char",
            "float", "double", "byte", "short", "int", "long" };
        if (in->a < 12) buf_lit(ops, at[in->a]);
        else buf_dec(ops, in->a);
        break;
    }
    case JVF_INVOKEIF:
        bc_jc_cp_text(jc, (uint16_t)in->a, ops);
        if (in->b) { buf_lit(ops, " count="); buf_dec(ops, in->b); }
        break;
    case JVF_INVOKEDYN:
        bc_jc_cp_text(jc, (uint16_t)in->a, ops);
        break;
    case JVF_MULTIANEW:
        bc_jc_class_text(jc, (uint16_t)in->a, ops);
        buf_lit(ops, ", ");
        buf_dec(ops, in->b);
        break;
    case JVF_TABLESWITCH: case JVF_LOOKUPSWITCH: {
        buf_lit(ops, "default ");
        bc_append_label(ops, in->target);
        if (in->sw_n) {
            buf_lit(ops, "; ");
            uint16_t cap = in->sw_n < 8 ? in->sw_n : 8;
            for (uint16_t k = 0; k < cap; ++k) {
                uint32_t si = in->sw_off + k;
                if (si >= bc->nsw) break;
                if (k) buf_lit(ops, ", ");
                buf_i64(ops, bc->sw[si].key);
                buf_ch(ops, ':');
                bc_append_label(ops, bc->sw[si].target);
            }
            if (in->sw_n > cap) {
                buf_lit(ops, ", ... (");
                buf_dec(ops, in->sw_n);
                buf_lit(ops, " cases)");
            }
        }
        break;
    }
    default: break;
    }
}

static void bc_desc_params(const uint8_t *desc, size_t dlen, int *argc,
                           int *slots, int *ret_void, int *ret_wide)
{
    int count = 0, sl = 0, rv = 0, rw = 0;
    size_t i = 0;
    if (dlen && desc[0] == '(') {
        i = 1;
        while (i < dlen && desc[i] != ')') {
            int slot = 1;
            while (i < dlen && desc[i] == '[') { i++; slot = 1; }
            if (i >= dlen) break;
            uint8_t c = desc[i];
            if (c == 'J' || c == 'D') slot = 2;
            if (c == 'L') {
                i++;
                while (i < dlen && desc[i] != ';') i++;
            }
            i++;
            count++;
            sl += slot;
        }
        if (i < dlen && desc[i] == ')') i++;
        while (i < dlen && desc[i] == '[') i++;
        if (i >= dlen || desc[i] == 'V') rv = 1;
        else if (desc[i] == 'J' || desc[i] == 'D') rw = 1;
    } else if (dlen > 0 && (desc[0] == 'J' || desc[0] == 'D')) {
        rw = 1;
    }
    if (argc) *argc = count;
    if (slots) *slots = sl;
    if (ret_void) *ret_void = rv;
    if (ret_wide) *ret_wide = rw;
}

static void bc_jvm_local_name(const BcJc *jc, const BcJcMethod *m,
                              uint32_t slot, Buf *o)
{
    const uint8_t *desc = NULL;
    size_t dlen = 0;
    if (m && bc_jc_valid_utf(jc, m->desc_idx)) {
        desc = jc->cp[m->desc_idx].utf;
        dlen = jc->cp[m->desc_idx].utflen;
    }
    int static_m = m && (m->access & 0x0008);
    uint32_t cur = 0;
    int argi = 0;
    if (!static_m) {
        if (slot == 0) { buf_lit(o, "this"); return; }
        cur = 1;
    }
    size_t i = 0;
    if (desc && dlen && desc[0] == '(') i = 1;
    while (desc && i < dlen && desc[i] != ')') {
        uint32_t start = cur;
        int sw = 1;
        while (i < dlen && desc[i] == '[') { i++; sw = 1; }
        if (i >= dlen) break;
        uint8_t c = desc[i];
        if (c == 'J' || c == 'D') sw = 2;
        if (c == 'L') { i++; while (i < dlen && desc[i] != ';') i++; }
        i++;
        if (slot >= start && slot < start + (uint32_t)sw) {
            buf_lit(o, "arg");
            buf_dec(o, (uint64_t)argi);
            return;
        }
        cur += (uint32_t)sw;
        argi++;
    }
    buf_lit(o, "local");
    buf_dec(o, slot);
}

typedef struct {
    Buf b;
    uint8_t wide;
    uint8_t is_call;
} BcJvmSlot;

static void bc_expr_clamp(Buf *b)
{
    if (b->len > 256) {
        b->len = 253;
        b->data[b->len++] = '.';
        b->data[b->len++] = '.';
        b->data[b->len++] = '.';
    }
}

static void bc_jvm_push(BcJvmSlot *st, int *sp, const uint8_t *text, size_t len,
                        int wide, int is_call)
{
    if (*sp >= 64) { *sp = 0; }
    BcJvmSlot *s = &st[*sp];
    buf_reset(&s->b);
    buf_put(&s->b, text, len);
    bc_expr_clamp(&s->b);
    s->wide = (uint8_t)(wide != 0);
    s->is_call = (uint8_t)(is_call != 0);
    (*sp)++;
}

static void bc_jvm_push_lit(BcJvmSlot *st, int *sp, const char *text, int wide)
{
    bc_jvm_push(st, sp, (const uint8_t *)text, strlen(text), wide, 0);
}

static void bc_jvm_pop_copy(BcJvmSlot *st, int *sp, Buf *out,
                            uint8_t *wide, uint8_t *is_call)
{
    buf_reset(out);
    if (*sp <= 0) {
        buf_lit(out, "unknown");
        if (wide) *wide = 0;
        if (is_call) *is_call = 0;
        return;
    }
    BcJvmSlot *s = &st[--(*sp)];
    buf_put(out, s->b.data ? s->b.data : (const uint8_t *)"", s->b.len);
    if (wide) *wide = s->wide;
    if (is_call) *is_call = s->is_call;
}

static void bc_jvm_bin(BcJvmSlot *st, int *sp, const char *op, int wide_out)
{
    Buf r = {0}, l = {0}, out = {0};
    uint8_t rw = 0, rc = 0, lw = 0, lc = 0;
    bc_jvm_pop_copy(st, sp, &r, &rw, &rc);
    bc_jvm_pop_copy(st, sp, &l, &lw, &lc);
    buf_ch(&out, '(');
    buf_put(&out, l.data ? l.data : (const uint8_t *)"", l.len);
    buf_lit(&out, op);
    buf_put(&out, r.data ? r.data : (const uint8_t *)"", r.len);
    buf_ch(&out, ')');
    bc_expr_clamp(&out);
    bc_jvm_push(st, sp, out.data ? out.data : (const uint8_t *)"", out.len,
                wide_out || rw || lw, rc || lc);
    free(r.data); free(l.data); free(out.data);
}

static void bc_jvm_unary(BcJvmSlot *st, int *sp, const char *prefix, int wide_out)
{
    Buf x = {0}, out = {0};
    uint8_t w = 0, ic = 0;
    bc_jvm_pop_copy(st, sp, &x, &w, &ic);
    buf_ch(&out, '(');
    if (prefix) buf_lit(&out, prefix);
    buf_put(&out, x.data ? x.data : (const uint8_t *)"", x.len);
    buf_ch(&out, ')');
    bc_expr_clamp(&out);
    bc_jvm_push(st, sp, out.data ? out.data : (const uint8_t *)"", out.len,
                wide_out || w, ic);
    free(x.data); free(out.data);
}

static void bc_jvm_flush_calls(BcJvmSlot *st, int *sp, BcLineWriter *lw, uint32_t off)
{
    for (int k = 0; k < *sp && !lw->truncated; ++k) {
        if (!st[k].is_call) continue;
        Buf line = {0};
        buf_put(&line, st[k].b.data ? st[k].b.data : (const uint8_t *)"", st[k].b.len);
        buf_ch(&line, ';');
        bc_lw_line(lw, off, line.data ? line.data : (const uint8_t *)"", line.len);
        free(line.data);
    }
    *sp = 0;
}

static void bc_jvm_emit_line_buf(BcLineWriter *lw, uint32_t off, Buf *line)
{
    bc_lw_line(lw, off, line->data ? line->data : (const uint8_t *)"", line->len);
}

static void bc_jvm_args_pop(BcJvmSlot *st, int *sp, int argc, Buf *out)
{
    buf_reset(out);
    if (argc <= 0) return;
    if (argc > 32) {
        for (int k = 0; k < argc; ++k) {
            uint8_t w, c;
            Buf tmp = {0};
            bc_jvm_pop_copy(st, sp, &tmp, &w, &c);
            free(tmp.data);
        }
        buf_lit(out, "...");
        return;
    }
    Buf parts[32];
    memset(parts, 0, sizeof parts);
    for (int k = argc - 1; k >= 0; --k) {
        uint8_t w, c;
        bc_jvm_pop_copy(st, sp, &parts[k], &w, &c);
    }
    for (int k = 0; k < argc; ++k) {
        if (k) buf_lit(out, ", ");
        buf_put(out, parts[k].data ? parts[k].data : (const uint8_t *)"", parts[k].len);
    }
    for (int k = 0; k < argc; ++k) free(parts[k].data);
}

static void bc_jvm_replace_stack(BcJvmSlot *st, int sp, const Buf *old,
                                 const Buf *nw)
{
    for (int k = 0; k < sp; ++k) {
        if (st[k].b.len == old->len && st[k].b.len
            && memcmp(st[k].b.data, old->data, old->len) == 0) {
            buf_reset(&st[k].b);
            buf_put(&st[k].b, nw->data ? nw->data : (const uint8_t *)"", nw->len);
        }
    }
}

static int bc_jvm_stack_has(const BcJvmSlot *st, int sp, const Buf *val)
{
    for (int k = 0; k < sp; ++k)
        if (st[k].b.len == val->len && st[k].b.len
            && memcmp(st[k].b.data, val->data, val->len) == 0)
            return 1;
    return 0;
}

static void bc_jvm_pseudo(void *ctx, const BcCode *bc, const BcCfg *cfg,
                          BcLineWriter *lw)
{
    const BcJvmCtx *cx = ctx;
    const BcJc *jc = cx->jc;
    const BcJcMethod *m = cx->m;
    BcJvmSlot stack[64];
    memset(stack, 0, sizeof stack);
    Buf line = {0}, tmp = {0}, t2 = {0}, t3 = {0}, args = {0};
    for (size_t bi = 0; bi < cfg->nblocks && !lw->truncated; ++bi) {
        const BcBlock *blk = &cfg->blocks[bi];
        int sp = 0;
        for (int k = 0; k < 64; ++k) {
            buf_reset(&stack[k].b);
            stack[k].wide = 0;
            stack[k].is_call = 0;
        }
        const BcInsn *first = &bc->ins[blk->start];
        if (cfg->labeled[bi]) {
            buf_reset(&line);
            bc_append_label(&line, (int32_t)first->off);
            buf_ch(&line, ':');
            bc_jvm_emit_line_buf(lw, first->off, &line);
            if (lw->truncated) break;
        }
        int is_handler = 0;
        for (size_t h = 0; h < bc->nh; ++h)
            if (bc->handlers[h].handler == first->off) { is_handler = 1; break; }
        if (is_handler) bc_jvm_push_lit(stack, &sp, "exception", 0);
        for (uint32_t ii = blk->start; ii <= blk->end && !lw->truncated; ++ii) {
            const BcInsn *in = &bc->ins[ii];
            uint32_t off = in->off;
            uint8_t op = in->op < 202 ? (uint8_t)in->op : 0;
            switch (op) {
            case 0: break;
            case 1: bc_jvm_push_lit(stack, &sp, "NULL", 0); break;
            case 2: bc_jvm_push_lit(stack, &sp, "-1", 0); break;
            case 3: case 4: case 5: case 6: case 7: case 8: {
                char num[2] = { (char)('0' + (op - 3)), 0 };
                bc_jvm_push_lit(stack, &sp, num, 0);
                break;
            }
            case 9: bc_jvm_push_lit(stack, &sp, "0L", 1); break;
            case 10: bc_jvm_push_lit(stack, &sp, "1L", 1); break;
            case 11: bc_jvm_push_lit(stack, &sp, "0.0f", 0); break;
            case 12: bc_jvm_push_lit(stack, &sp, "1.0f", 0); break;
            case 13: bc_jvm_push_lit(stack, &sp, "2.0f", 0); break;
            case 14: bc_jvm_push_lit(stack, &sp, "0.0", 1); break;
            case 15: bc_jvm_push_lit(stack, &sp, "1.0", 1); break;
            case 16: case 17:
                buf_reset(&tmp); buf_i64(&tmp, in->imm);
                bc_jvm_push(stack, &sp, tmp.data, tmp.len, 0, 0);
                break;
            case 18: case 19: case 20: {
                buf_reset(&tmp);
                bc_jc_cp_text(jc, (uint16_t)in->a, &tmp);
                int wide = op == 20;
                if (in->a < jc->cp_count) {
                    uint8_t tag = jc->cp[in->a].tag;
                    if (tag == 5 || tag == 6) wide = 1;
                }
                bc_jvm_push(stack, &sp, tmp.data, tmp.len, wide, 0);
                break;
            }
            case 21: case 22: case 23: case 24: case 25:
            case 26: case 27: case 28: case 29: case 30: case 31: case 32:
            case 33: case 34: case 35: case 36: case 37: case 38: case 39:
            case 40: case 41: case 42: case 43: case 44: case 45: {
                uint32_t slot = (op >= 26) ? (uint32_t)((op - 26) & 3) : in->a;
                int wide = (op == 22 || op == 24 || (op >= 30 && op <= 33)
                            || (op >= 38 && op <= 41));
                buf_reset(&tmp);
                bc_jvm_local_name(jc, m, slot, &tmp);
                bc_jvm_push(stack, &sp, tmp.data, tmp.len, wide, 0);
                break;
            }
            case 54: case 55: case 56: case 57: case 58:
            case 59: case 60: case 61: case 62: case 63: case 64: case 65:
            case 66: case 67: case 68: case 69: case 70: case 71: case 72:
            case 73: case 74: case 75: case 76: case 77: case 78: {
                uint32_t slot = (op >= 59) ? (uint32_t)((op - 59) & 3) : in->a;
                uint8_t vw = 0, vc = 0;
                bc_jvm_pop_copy(stack, &sp, &tmp, &vw, &vc);
                buf_reset(&line);
                bc_jvm_local_name(jc, m, slot, &line);
                buf_lit(&line, " = ");
                buf_put(&line, tmp.data, tmp.len);
                buf_ch(&line, ';');
                bc_jvm_emit_line_buf(lw, off, &line);
                break;
            }
            case 87: {
                uint8_t vw = 0, vc = 0;
                bc_jvm_pop_copy(stack, &sp, &tmp, &vw, &vc);
                if (vc) {
                    buf_reset(&line);
                    buf_put(&line, tmp.data, tmp.len);
                    buf_ch(&line, ';');
                    bc_jvm_emit_line_buf(lw, off, &line);
                }
                break;
            }
            case 88: {
                uint8_t vw = 0, vc = 0;
                bc_jvm_pop_copy(stack, &sp, &tmp, &vw, &vc);
                if (vc) {
                    buf_reset(&line); buf_put(&line, tmp.data, tmp.len); buf_ch(&line, ';');
                    bc_jvm_emit_line_buf(lw, off, &line);
                }
                if (!vw) {
                    uint8_t vw2 = 0, vc2 = 0;
                    bc_jvm_pop_copy(stack, &sp, &tmp, &vw2, &vc2);
                    if (vc2) {
                        buf_reset(&line); buf_put(&line, tmp.data, tmp.len); buf_ch(&line, ';');
                        bc_jvm_emit_line_buf(lw, off, &line);
                    }
                }
                break;
            }
            case 89: {
                if (sp > 0) {
                    Buf cp = {0};
                    buf_put(&cp, stack[sp - 1].b.data ? stack[sp - 1].b.data : (const uint8_t *)"",
                            stack[sp - 1].b.len);
                    uint8_t w = stack[sp - 1].wide, ic = stack[sp - 1].is_call;
                    bc_jvm_push(stack, &sp, cp.data, cp.len, w, ic);
                    free(cp.data);
                } else bc_jvm_push_lit(stack, &sp, "unknown", 0);
                break;
            }
            case 95:
                if (sp >= 2) {
                    BcJvmSlot t = stack[sp - 2];
                    stack[sp - 2] = stack[sp - 1];
                    stack[sp - 1] = t;
                }
                break;
            case 90: {
                if (sp >= 2 && !stack[sp - 1].wide && !stack[sp - 2].wide) {
                    Buf a = {0}, b = {0};
                    buf_put(&a, stack[sp - 1].b.data ? stack[sp - 1].b.data : (const uint8_t *)"",
                            stack[sp - 1].b.len);
                    buf_put(&b, stack[sp - 2].b.data ? stack[sp - 2].b.data : (const uint8_t *)"",
                            stack[sp - 2].b.len);
                    uint8_t ac = stack[sp - 1].is_call, bc2 = stack[sp - 2].is_call;
                    buf_reset(&stack[sp - 2].b);
                    buf_put(&stack[sp - 2].b, a.data, a.len);
                    stack[sp - 2].is_call = ac;
                    buf_reset(&stack[sp - 1].b);
                    buf_put(&stack[sp - 1].b, b.data, b.len);
                    stack[sp - 1].is_call = bc2;
                    bc_jvm_push(stack, &sp, a.data, a.len, 0, ac);
                    free(a.data); free(b.data);
                } else {
                    bc_jvm_flush_calls(stack, &sp, lw, off);
                }
                break;
            }
            case 91: case 92: case 93: case 94:
                bc_jvm_flush_calls(stack, &sp, lw, off);
                break;
            case 96: case 98: bc_jvm_bin(stack, &sp, " + ", 0); break;
            case 97: bc_jvm_bin(stack, &sp, " + ", 1); break;
            case 99: bc_jvm_bin(stack, &sp, " + ", 1); break;
            case 100: case 102: bc_jvm_bin(stack, &sp, " - ", 0); break;
            case 101: case 103: bc_jvm_bin(stack, &sp, " - ", 1); break;
            case 104: case 106: bc_jvm_bin(stack, &sp, " * ", 0); break;
            case 105: case 107: bc_jvm_bin(stack, &sp, " * ", 1); break;
            case 108: case 110: bc_jvm_bin(stack, &sp, " / ", 0); break;
            case 109: case 111: bc_jvm_bin(stack, &sp, " / ", 1); break;
            case 112: case 114: bc_jvm_bin(stack, &sp, " % ", 0); break;
            case 113: case 115: bc_jvm_bin(stack, &sp, " % ", 1); break;
            case 116: case 118: bc_jvm_unary(stack, &sp, "-", 0); break;
            case 117: case 119: bc_jvm_unary(stack, &sp, "-", 1); break;
            case 120: case 122: case 124: case 126: case 128: case 130: {
                const char *o = (op == 120) ? " << " : (op == 122) ? " >> "
                    : (op == 124) ? " >>> " : (op == 126) ? " & "
                    : (op == 128) ? " | " : " ^ ";
                bc_jvm_bin(stack, &sp, o, 0);
                break;
            }
            case 121: case 123: case 125: case 127: case 129: case 131: {
                const char *o = (op == 121) ? " << " : (op == 123) ? " >> "
                    : (op == 125) ? " >>> " : (op == 127) ? " & "
                    : (op == 129) ? " | " : " ^ ";
                bc_jvm_bin(stack, &sp, o, 1);
                break;
            }
            case 132: {
                buf_reset(&line);
                bc_jvm_local_name(jc, m, in->a, &line);
                buf_lit(&line, in->imm >= 0 ? " += " : " -= ");
                buf_i64(&line, in->imm >= 0 ? in->imm : -in->imm);
                buf_ch(&line, ';');
                bc_jvm_emit_line_buf(lw, off, &line);
                break;
            }
            case 133: bc_jvm_unary(stack, &sp, "(long)", 1); break;
            case 134: bc_jvm_unary(stack, &sp, "(float)", 0); break;
            case 135: bc_jvm_unary(stack, &sp, "(double)", 1); break;
            case 136: bc_jvm_unary(stack, &sp, "(int)", 0); break;
            case 137: bc_jvm_unary(stack, &sp, "(float)", 0); break;
            case 138: bc_jvm_unary(stack, &sp, "(double)", 1); break;
            case 139: bc_jvm_unary(stack, &sp, "(int)", 0); break;
            case 140: bc_jvm_unary(stack, &sp, "(long)", 1); break;
            case 141: bc_jvm_unary(stack, &sp, "(double)", 1); break;
            case 142: bc_jvm_unary(stack, &sp, "(int)", 0); break;
            case 143: bc_jvm_unary(stack, &sp, "(long)", 1); break;
            case 144: bc_jvm_unary(stack, &sp, "(float)", 0); break;
            case 145: bc_jvm_unary(stack, &sp, "(int8_t)", 0); break;
            case 146: bc_jvm_unary(stack, &sp, "(uint16_t)", 0); break;
            case 147: bc_jvm_unary(stack, &sp, "(int16_t)", 0); break;
            case 148: case 149: case 150: case 151: case 152: {
                Buf r = {0}, l = {0};
                uint8_t w, c;
                bc_jvm_pop_copy(stack, &sp, &r, &w, &c);
                bc_jvm_pop_copy(stack, &sp, &l, &w, &c);
                buf_reset(&tmp);
                buf_lit(&tmp, "cmp(");
                buf_put(&tmp, l.data, l.len);
                buf_lit(&tmp, ", ");
                buf_put(&tmp, r.data, r.len);
                buf_ch(&tmp, ')');
                bc_expr_clamp(&tmp);
                bc_jvm_push(stack, &sp, tmp.data, tmp.len, 0, 0);
                free(r.data); free(l.data);
                break;
            }
            case 153: case 154: case 155: case 156: case 157: case 158:
            case 198: case 199: {
                uint8_t vw = 0, vc = 0;
                bc_jvm_pop_copy(stack, &sp, &tmp, &vw, &vc);
                const char *cmp = (op == 153 || op == 198) ? " == "
                    : (op == 154 || op == 199) ? " != "
                    : op == 155 ? " < " : op == 156 ? " >= "
                    : op == 157 ? " > " : " <= ";
                const char *rhs = (op == 198 || op == 199) ? "NULL" : "0";
                buf_reset(&line);
                buf_lit(&line, "if (");
                buf_put(&line, tmp.data, tmp.len);
                buf_lit(&line, cmp);
                buf_lit(&line, rhs);
                buf_lit(&line, ") goto ");
                bc_append_label(&line, in->target);
                buf_ch(&line, ';');
                bc_jvm_emit_line_buf(lw, off, &line);
                break;
            }
            case 159: case 160: case 161: case 162: case 163: case 164:
            case 165: case 166: {
                Buf r = {0}, l = {0};
                uint8_t w, c;
                bc_jvm_pop_copy(stack, &sp, &r, &w, &c);
                bc_jvm_pop_copy(stack, &sp, &l, &w, &c);
                const char *cmp = (op == 159 || op == 165) ? " == "
                    : (op == 160 || op == 166) ? " != "
                    : op == 161 ? " < " : op == 162 ? " >= "
                    : op == 163 ? " > " : " <= ";
                buf_reset(&line);
                buf_lit(&line, "if (");
                buf_put(&line, l.data, l.len);
                buf_lit(&line, cmp);
                buf_put(&line, r.data, r.len);
                buf_lit(&line, ") goto ");
                bc_append_label(&line, in->target);
                buf_ch(&line, ';');
                bc_jvm_emit_line_buf(lw, off, &line);
                free(r.data); free(l.data);
                break;
            }
            case 167: case 200:
                bc_jvm_flush_calls(stack, &sp, lw, off);
                buf_reset(&line);
                buf_lit(&line, "goto ");
                bc_append_label(&line, in->target);
                buf_ch(&line, ';');
                bc_jvm_emit_line_buf(lw, off, &line);
                break;
            case 168: case 201:
                bc_jvm_flush_calls(stack, &sp, lw, off);
                buf_reset(&line);
                buf_lit(&line, "/* jsr ");
                bc_append_label(&line, in->target);
                buf_lit(&line, " */");
                bc_jvm_emit_line_buf(lw, off, &line);
                break;
            case 169:
                buf_reset(&line);
                buf_lit(&line, "/* ret ");
                bc_jvm_local_name(jc, m, in->a, &line);
                buf_lit(&line, " */");
                bc_jvm_emit_line_buf(lw, off, &line);
                break;
            case 170: case 171: {
                uint8_t vw = 0, vc = 0;
                bc_jvm_pop_copy(stack, &sp, &tmp, &vw, &vc);
                buf_reset(&line);
                buf_lit(&line, "switch (");
                buf_put(&line, tmp.data, tmp.len);
                buf_lit(&line, ") {");
                bc_jvm_emit_line_buf(lw, off, &line);
                for (uint16_t k = 0; k < in->sw_n && !lw->truncated; ++k) {
                    uint32_t si = in->sw_off + k;
                    if (si >= bc->nsw) break;
                    buf_reset(&line);
                    buf_lit(&line, "case ");
                    buf_i64(&line, bc->sw[si].key);
                    buf_lit(&line, ": goto ");
                    bc_append_label(&line, bc->sw[si].target);
                    buf_ch(&line, ';');
                    bc_jvm_emit_line_buf(lw, off, &line);
                }
                if (!lw->truncated) {
                    buf_reset(&line);
                    buf_lit(&line, "default: goto ");
                    bc_append_label(&line, in->target);
                    buf_ch(&line, ';');
                    bc_jvm_emit_line_buf(lw, off, &line);
                    bc_lw_lit(lw, off, "}");
                }
                break;
            }
            case 172: case 173: case 174: case 175: case 176: {
                uint8_t vw = 0, vc = 0;
                bc_jvm_pop_copy(stack, &sp, &tmp, &vw, &vc);
                buf_reset(&line);
                buf_lit(&line, "return ");
                buf_put(&line, tmp.data, tmp.len);
                buf_ch(&line, ';');
                bc_jvm_emit_line_buf(lw, off, &line);
                break;
            }
            case 177:
                bc_lw_lit(lw, off, "return;");
                break;
            case 178: case 179: case 180: case 181: {
                Buf cls = {0};
                const uint8_t *fn = NULL, *fd = NULL;
                size_t fnl = 0, fdl = 0;
                int has = bc_jc_field_ref(jc, (uint16_t)in->a, &cls, &fn, &fnl, &fd, &fdl);
                (void)fd; (void)fdl;
                if (op == 178) {
                    buf_reset(&tmp);
                    if (has) {
                        buf_put(&tmp, cls.data ? cls.data : (const uint8_t *)"", cls.len);
                        buf_ch(&tmp, '.');
                        buf_put(&tmp, fn, fnl);
                    } else bc_jc_cp_text(jc, (uint16_t)in->a, &tmp);
                    bc_jvm_push(stack, &sp, tmp.data, tmp.len, 0, 0);
                } else if (op == 179) {
                    uint8_t vw = 0, vc = 0;
                    bc_jvm_pop_copy(stack, &sp, &tmp, &vw, &vc);
                    buf_reset(&line);
                    if (has) {
                        buf_put(&line, cls.data ? cls.data : (const uint8_t *)"", cls.len);
                        buf_ch(&line, '.');
                        buf_put(&line, fn, fnl);
                    } else {
                        buf_reset(&t2); bc_jc_cp_text(jc, (uint16_t)in->a, &t2);
                        buf_put(&line, t2.data ? t2.data : (const uint8_t *)"", t2.len);
                    }
                    buf_lit(&line, " = ");
                    buf_put(&line, tmp.data, tmp.len);
                    buf_ch(&line, ';');
                    bc_jvm_emit_line_buf(lw, off, &line);
                } else if (op == 180) {
                    uint8_t ow = 0, oc = 0;
                    Buf obj = {0};
                    bc_jvm_pop_copy(stack, &sp, &obj, &ow, &oc);
                    buf_reset(&line);
                    buf_put(&line, obj.data ? obj.data : (const uint8_t *)"", obj.len);
                    buf_ch(&line, '.');
                    if (has) buf_put(&line, fn, fnl);
                    else buf_lit(&line, "field");
                    bc_expr_clamp(&line);
                    bc_jvm_push(stack, &sp, line.data, line.len, 0, 0);
                    free(obj.data);
                } else {
                    uint8_t vw = 0, vc = 0, ow = 0, oc = 0;
                    Buf val = {0}, obj = {0};
                    bc_jvm_pop_copy(stack, &sp, &val, &vw, &vc);
                    bc_jvm_pop_copy(stack, &sp, &obj, &ow, &oc);
                    buf_reset(&line);
                    buf_put(&line, obj.data ? obj.data : (const uint8_t *)"", obj.len);
                    buf_ch(&line, '.');
                    if (has) buf_put(&line, fn, fnl);
                    else buf_lit(&line, "field");
                    buf_lit(&line, " = ");
                    buf_put(&line, val.data, val.len);
                    buf_ch(&line, ';');
                    bc_jvm_emit_line_buf(lw, off, &line);
                    free(val.data); free(obj.data);
                }
                free(cls.data);
                break;
            }
            case 182: case 183: case 184: case 185: case 186: {
                Buf cls = {0};
                const uint8_t *mname = NULL, *mdesc = NULL;
                size_t mnl = 0, mdl = 0;
                int has = bc_jc_method_ref(jc, (uint16_t)in->a, &cls, &mname, &mnl,
                                           &mdesc, &mdl);
                int argc = 0, slots = 0, ret_void = 0, ret_wide = 0;
                if (has)
                    bc_desc_params(mdesc, mdl, &argc, &slots, &ret_void, &ret_wide);
                bc_jvm_args_pop(stack, &sp, argc, &args);
                buf_reset(&line);
                if (op == 184 || op == 186) {
                    if (has && cls.len) {
                        buf_put(&line, cls.data, cls.len);
                        buf_ch(&line, '.');
                    }
                    if (has) buf_put(&line, mname, mnl);
                    else buf_lit(&line, "call");
                    buf_ch(&line, '(');
                    buf_put(&line, args.data ? args.data : (const uint8_t *)"", args.len);
                    buf_ch(&line, ')');
                } else {
                    uint8_t ow = 0, oc = 0;
                    Buf obj = {0};
                    bc_jvm_pop_copy(stack, &sp, &obj, &ow, &oc);
                    int is_ctor = has && mnl == 6 && memcmp(mname, "<init>", 6) == 0;
                    int is_new = obj.len >= 4 && memcmp(obj.data, "new ", 4) == 0;
                    if (is_ctor && is_new) {
                        buf_put(&line, obj.data, obj.len);
                        buf_ch(&line, '(');
                        buf_put(&line, args.data ? args.data : (const uint8_t *)"", args.len);
                        buf_ch(&line, ')');
                    } else {
                        buf_put(&line, obj.data ? obj.data : (const uint8_t *)"", obj.len);
                        buf_lit(&line, "->");
                        if (has) buf_put(&line, mname, mnl);
                        else buf_lit(&line, "method");
                        buf_ch(&line, '(');
                        buf_put(&line, args.data ? args.data : (const uint8_t *)"", args.len);
                        buf_ch(&line, ')');
                    }
                    if (is_ctor && is_new) {
                        if (bc_jvm_stack_has(stack, sp, &obj)) {
                            bc_jvm_replace_stack(stack, sp, &obj, &line);
                            free(obj.data);
                            free(cls.data);
                            break;
                        }
                    }
                    free(obj.data);
                }
                bc_expr_clamp(&line);
                if (ret_void) {
                    buf_ch(&line, ';');
                    bc_jvm_emit_line_buf(lw, off, &line);
                } else {
                    bc_jvm_push(stack, &sp, line.data, line.len, ret_wide, 1);
                }
                free(cls.data);
                break;
            }
            case 187: {
                buf_reset(&tmp);
                bc_jc_class_text(jc, (uint16_t)in->a, &tmp);
                buf_reset(&line);
                buf_lit(&line, "new ");
                buf_put(&line, tmp.data, tmp.len);
                bc_jvm_push(stack, &sp, line.data, line.len, 0, 0);
                break;
            }
            case 188: case 189: case 197: {
                Buf cnt = {0};
                uint8_t cw = 0, cc = 0;
                if (op == 197) {
                    for (uint32_t d = 0; d < in->b; ++d) {
                        uint8_t w2 = 0, c2 = 0;
                        bc_jvm_pop_copy(stack, &sp, &tmp, &w2, &c2);
                    }
                } else {
                    bc_jvm_pop_copy(stack, &sp, &cnt, &cw, &cc);
                }
                buf_reset(&tmp);
                if (op == 188 && in->a < 12) {
                    static const char *const at[] = { "", "", "", "", "boolean", "char",
                        "float", "double", "byte", "short", "int", "long" };
                    buf_lit(&tmp, at[in->a]);
                } else {
                    bc_jc_class_text(jc, (uint16_t)in->a, &tmp);
                }
                buf_reset(&line);
                buf_lit(&line, "new ");
                buf_put(&line, tmp.data, tmp.len);
                if (op == 197) {
                    for (uint32_t d = 0; d < in->b; ++d) buf_lit(&line, "[]");
                } else {
                    buf_ch(&line, '[');
                    buf_put(&line, cnt.data ? cnt.data : (const uint8_t *)"", cnt.len);
                    buf_ch(&line, ']');
                }
                bc_jvm_push(stack, &sp, line.data, line.len, 0, 0);
                free(cnt.data);
                break;
            }
            case 190: {
                uint8_t vw = 0, vc = 0;
                bc_jvm_pop_copy(stack, &sp, &tmp, &vw, &vc);
                buf_reset(&line);
                buf_put(&line, tmp.data, tmp.len);
                buf_lit(&line, ".length");
                bc_expr_clamp(&line);
                bc_jvm_push(stack, &sp, line.data, line.len, 0, 0);
                break;
            }
            case 191: {
                uint8_t vw = 0, vc = 0;
                bc_jvm_pop_copy(stack, &sp, &tmp, &vw, &vc);
                buf_reset(&line);
                buf_lit(&line, "throw ");
                buf_put(&line, tmp.data, tmp.len);
                buf_ch(&line, ';');
                bc_jvm_emit_line_buf(lw, off, &line);
                sp = 0;
                break;
            }
            case 192: {
                uint8_t vw = 0, vc = 0;
                bc_jvm_pop_copy(stack, &sp, &tmp, &vw, &vc);
                buf_reset(&line);
                buf_ch(&line, '(');
                bc_jc_class_text(jc, (uint16_t)in->a, &line);
                buf_lit(&line, ")");
                buf_put(&line, tmp.data, tmp.len);
                bc_expr_clamp(&line);
                bc_jvm_push(stack, &sp, line.data, line.len, 0, 0);
                break;
            }
            case 193: {
                uint8_t vw = 0, vc = 0;
                bc_jvm_pop_copy(stack, &sp, &tmp, &vw, &vc);
                buf_reset(&line);
                buf_put(&line, tmp.data, tmp.len);
                buf_lit(&line, " instanceof ");
                bc_jc_class_text(jc, (uint16_t)in->a, &line);
                bc_expr_clamp(&line);
                bc_jvm_push(stack, &sp, line.data, line.len, 0, 0);
                break;
            }
            case 194: case 195: {
                uint8_t vw = 0, vc = 0;
                bc_jvm_pop_copy(stack, &sp, &tmp, &vw, &vc);
                buf_reset(&line);
                buf_lit(&line, op == 194 ? "monitor_enter(" : "monitor_exit(");
                buf_put(&line, tmp.data, tmp.len);
                buf_lit(&line, ");");
                bc_jvm_emit_line_buf(lw, off, &line);
                break;
            }
            case 46: case 47: case 48: case 49: case 50: case 51: case 52: case 53: {
                Buf idx = {0}, arr = {0};
                uint8_t w, c;
                bc_jvm_pop_copy(stack, &sp, &idx, &w, &c);
                bc_jvm_pop_copy(stack, &sp, &arr, &w, &c);
                buf_reset(&line);
                buf_put(&line, arr.data, arr.len);
                buf_ch(&line, '[');
                buf_put(&line, idx.data, idx.len);
                buf_ch(&line, ']');
                bc_expr_clamp(&line);
                bc_jvm_push(stack, &sp, line.data, line.len, op == 47 || op == 49, 0);
                free(idx.data); free(arr.data);
                break;
            }
            case 79: case 80: case 81: case 82: case 83: case 84: case 85: case 86: {
                Buf val = {0}, idx = {0}, arr = {0};
                uint8_t w, c;
                bc_jvm_pop_copy(stack, &sp, &val, &w, &c);
                bc_jvm_pop_copy(stack, &sp, &idx, &w, &c);
                bc_jvm_pop_copy(stack, &sp, &arr, &w, &c);
                buf_reset(&line);
                buf_put(&line, arr.data, arr.len);
                buf_ch(&line, '[');
                buf_put(&line, idx.data, idx.len);
                buf_lit(&line, "] = ");
                buf_put(&line, val.data, val.len);
                buf_ch(&line, ';');
                bc_jvm_emit_line_buf(lw, off, &line);
                free(val.data); free(idx.data); free(arr.data);
                break;
            }
            default: {
                BcJvmCtx fcx = { jc, m };
                bc_jvm_format(&fcx, bc, in, &t2, &t3);
                buf_reset(&line);
                buf_lit(&line, "/* unsupported: ");
                buf_put(&line, t2.data, t2.len);
                if (t3.len) { buf_ch(&line, ' '); buf_put(&line, t3.data, t3.len); }
                buf_lit(&line, " */");
                bc_jvm_emit_line_buf(lw, off, &line);
                bc_jvm_flush_calls(stack, &sp, lw, off);
                break;
            }
            }
        }
        if (!lw->truncated && blk->end + 1 < bc->nins) {
            const BcInsn *last = &bc->ins[blk->end];
            if (last->flow == BC_FLOW_COND || last->flow == BC_FLOW_CALL)
                bc_jvm_flush_calls(stack, &sp, lw, last->off);
        } else if (!lw->truncated) {
            const BcInsn *last = &bc->ins[blk->end];
            bc_jvm_flush_calls(stack, &sp, lw, last->off);
        }
    }
    free(line.data); free(tmp.data); free(t2.data); free(t3.data); free(args.data);
    for (int k = 0; k < 64; ++k) free(stack[k].b.data);
}

static int bc_jvm_list(Buf *out, const uint8_t *map, size_t sz, uint64_t cursor,
                       uint64_t limit, const uint8_t *filter, size_t filter_len)
{
    BcJc jc;
    if (!bc_jc_parse(map, sz, &jc))
        return AN_ERR_FORMAT;
    if (cursor > jc.methods_count) {
        bc_jc_free(&jc);
        return AN_ERR_CURSOR;
    }
    if (limit == 0) limit = 64;
    if (limit > 512) limit = 512;
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_hex_field(out, "size", sz, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, "JavaClass", 9);
    buf_dec_field(out, "major_version", fmt_rd16be(map + 6), &f);
    buf_dec_field(out, "minor_version", fmt_rd16be(map + 4), &f);
    buf_str_field(out, "class", jc.this_name ? jc.this_name : (const uint8_t *)"",
                  jc.this_name_len, &f);
    buf_key(out, "items", &f);
    buf_ch(out, '[');
    uint64_t emitted = 0, emitted_total = 0, more = 0, next_cursor = 0;
    for (uint64_t i = cursor; i < jc.n_methods; ++i) {
        const BcJcMethod *m = &jc.methods[i];
        size_t nlen = 0, dlen = 0;
        const uint8_t *nm = bc_jc_utf(&jc, m->name_idx, &nlen);
        const uint8_t *ds = bc_jc_utf(&jc, m->desc_idx, &dlen);
        (void)nm; (void)ds;
        if (filter_len) {
            int exact = 0;
            if (!bc_jc_method_matches(&jc, m, filter, filter_len, &exact))
                continue;
        }
        if (emitted >= limit) {
            more = 1;
            next_cursor = i;
            break;
        }
        if (emitted) buf_ch(out, ',');
        bc_jc_emit_method(out, &jc, m, i);
        emitted++;
    }
    if (cursor < jc.n_methods && !more)
        emitted_total = emitted;
    (void)emitted_total;
    buf_ch(out, ']');
    buf_dec_field(out, "methods_offset", cursor, &f);
    buf_dec_field(out, "methods_emitted", emitted, &f);
    buf_dec_field(out, "methods_total", jc.methods_count, &f);
    buf_dec_field(out, "methods_indexed", jc.n_methods, &f);
    buf_bool_field(out, "methods_truncated", jc.methods_truncated, &f);
    if (more) buf_dec_field(out, "next_cursor", next_cursor, &f);
    buf_key(out, "stop_reason", &f);
    buf_json_cstr(out, more ? "page_limit" : "end", more ? 10 : 3);
    buf_ch(out, '}');
    bc_jc_free(&jc);
    return AN_OK;
}

static int bc_jvm_detail(Buf *out, const uint8_t *map, size_t sz, uint64_t cursor,
                         uint64_t limit, uint64_t line_limit,
                         const uint8_t *selector, size_t selector_len)
{
    BcJc jc;
    if (!bc_jc_parse(map, sz, &jc))
        return AN_ERR_FORMAT;
    uint64_t target_idx = UINT64_MAX;
    uint64_t sel_index = 0;
    if (bc_selector_index(selector, selector_len, &sel_index)) {
        if (sel_index < jc.n_methods) target_idx = sel_index;
    } else {
        uint64_t first_sub = UINT64_MAX;
        for (uint64_t i = 0; i < jc.n_methods; ++i) {
            int exact = 0;
            if (!bc_jc_method_matches(&jc, &jc.methods[i], selector, selector_len, &exact))
                continue;
            if (exact) { target_idx = i; break; }
            if (first_sub == UINT64_MAX) first_sub = i;
        }
        if (target_idx == UINT64_MAX) target_idx = first_sub;
    }
    if (target_idx == UINT64_MAX) {
        bc_jc_free(&jc);
        return AN_ERR_NOT_FOUND;
    }
    const BcJcMethod *m = &jc.methods[target_idx];
    if (!m->has_code) {
        buf_ch(out, '{');
        int f = 1;
        buf_dec_field(out, "schema_version", 1, &f);
        buf_key(out, "format", &f);
        buf_json_cstr(out, "JavaClass", 9);
        buf_str_field(out, "class", jc.this_name ? jc.this_name : (const uint8_t *)"",
                      jc.this_name_len, &f);
        buf_key(out, "method", &f);
        bc_jc_emit_method(out, &jc, m, target_idx);
        buf_bool_field(out, "has_code", 0, &f);
        buf_dec_field(out, "instructions_total", 0, &f);
        buf_dec_field(out, "instructions_emitted", 0, &f);
        buf_key(out, "instructions", &f);
        buf_lit(out, "[]");
        buf_dec_field(out, "blocks_total", 0, &f);
        buf_key(out, "blocks", &f);
        buf_lit(out, "[]");
        buf_key(out, "lines", &f);
        buf_lit(out, "[]");
        buf_dec_field(out, "lines_emitted", 0, &f);
        buf_key(out, "stop_reason", &f);
        buf_json_cstr(out, "no_code", 7);
        buf_ch(out, '}');
        bc_jc_free(&jc);
        return AN_OK;
    }
    if (cursor > BC_MAX_INSNS) {
        bc_jc_free(&jc);
        return AN_ERR_CURSOR;
    }
    BcCode bc;
    bc_jvm_decode(&jc, m, &bc);
    BcCfg cfg;
    if (!bc_cfg_build(&bc, &cfg)) {
        bc_code_free(&bc);
        bc_jc_free(&jc);
        return AN_ERR_OOM;
    }
    if (cursor > bc.nins) {
        bc_cfg_free(&cfg);
        bc_code_free(&bc);
        bc_jc_free(&jc);
        return AN_ERR_CURSOR;
    }
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, "JavaClass", 9);
    buf_str_field(out, "class", jc.this_name ? jc.this_name : (const uint8_t *)"",
                  jc.this_name_len, &f);
    buf_key(out, "method", &f);
    bc_jc_emit_method(out, &jc, m, target_idx);
    BcJvmCtx fctx = { &jc, m };
    bc_emit_insn_page(out, &f, &bc, cursor, limit, bc_jvm_format, &fctx);
    bc_emit_blocks(out, &f, &bc, &cfg);
    bc_emit_handlers(out, &f, &bc);
    bc_emit_pseudocode(out, &f, &bc, &cfg, line_limit, bc_jvm_pseudo, &fctx);
    if (bc.decode_errors) buf_dec_field(out, "decode_errors", bc.decode_errors, &f);
    if (bc.unsupported) buf_dec_field(out, "unsupported_opcodes", bc.unsupported, &f);
    buf_bool_field(out, "truncated", bc.truncated, &f);
    buf_key(out, "stop_reason", &f);
    const char *sr = bc.stop_reason ? bc.stop_reason : "complete";
    buf_json_cstr(out, sr, strlen(sr));
    buf_ch(out, '}');
    bc_cfg_free(&cfg);
    bc_code_free(&bc);
    bc_jc_free(&jc);
    return AN_OK;
}
