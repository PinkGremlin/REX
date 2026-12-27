/* DEX bytecode analysis. */

enum {
    DF_10x = 0, DF_12x, DF_11n, DF_11x, DF_10t, DF_20t, DF_22x, DF_21t,
    DF_21s, DF_21h, DF_21c, DF_23x, DF_22b, DF_22t, DF_22s, DF_22c,
    DF_30t, DF_32x, DF_31i, DF_31t, DF_31c, DF_35c, DF_3rc, DF_45cc,
    DF_4rcc, DF_51l,
};

typedef struct { const char *mn; uint8_t fmt; } BcDexOp;

static const BcDexOp bc_dex_ops[256] = {
#define O(n, name, fmt) [n] = {name, fmt}
    O(0x00,"nop",DF_10x), O(0x01,"move",DF_12x), O(0x02,"move/from16",DF_22x),
    O(0x03,"move/16",DF_32x), O(0x04,"move-wide",DF_12x),
    O(0x05,"move-wide/from16",DF_22x), O(0x06,"move-wide/16",DF_32x),
    O(0x07,"move-object",DF_12x), O(0x08,"move-object/from16",DF_22x),
    O(0x09,"move-object/16",DF_32x), O(0x0a,"move-result",DF_11x),
    O(0x0b,"move-result-wide",DF_11x), O(0x0c,"move-result-object",DF_11x),
    O(0x0d,"move-exception",DF_11x), O(0x0e,"return-void",DF_10x),
    O(0x0f,"return",DF_11x), O(0x10,"return-wide",DF_11x),
    O(0x11,"return-object",DF_11x), O(0x12,"const/4",DF_11n),
    O(0x13,"const/16",DF_21s), O(0x14,"const",DF_31i),
    O(0x15,"const/high16",DF_21h), O(0x16,"const-wide/16",DF_21s),
    O(0x17,"const-wide/32",DF_31i), O(0x18,"const-wide",DF_51l),
    O(0x19,"const-wide/high16",DF_21h), O(0x1a,"const-string",DF_21c),
    O(0x1b,"const-string/jumbo",DF_31c), O(0x1c,"const-class",DF_21c),
    O(0x1d,"monitor-enter",DF_11x), O(0x1e,"monitor-exit",DF_11x),
    O(0x1f,"check-cast",DF_21c), O(0x20,"instance-of",DF_22c),
    O(0x21,"array-length",DF_12x), O(0x22,"new-instance",DF_21c),
    O(0x23,"new-array",DF_22c), O(0x24,"filled-new-array",DF_35c),
    O(0x25,"filled-new-array/range",DF_3rc), O(0x26,"fill-array-data",DF_31t),
    O(0x27,"throw",DF_11x), O(0x28,"goto",DF_10t), O(0x29,"goto/16",DF_20t),
    O(0x2a,"goto/32",DF_30t), O(0x2b,"packed-switch",DF_31t),
    O(0x2c,"sparse-switch",DF_31t), O(0x2d,"cmpl-float",DF_23x),
    O(0x2e,"cmpg-float",DF_23x), O(0x2f,"cmpl-double",DF_23x),
    O(0x30,"cmpg-double",DF_23x), O(0x31,"cmp-long",DF_23x),
    O(0x32,"if-eq",DF_22t), O(0x33,"if-ne",DF_22t), O(0x34,"if-lt",DF_22t),
    O(0x35,"if-ge",DF_22t), O(0x36,"if-gt",DF_22t), O(0x37,"if-le",DF_22t),
    O(0x38,"if-eqz",DF_21t), O(0x39,"if-nez",DF_21t), O(0x3a,"if-ltz",DF_21t),
    O(0x3b,"if-gez",DF_21t), O(0x3c,"if-gtz",DF_21t), O(0x3d,"if-lez",DF_21t),
    O(0x44,"aget",DF_23x), O(0x45,"aget-wide",DF_23x), O(0x46,"aget-object",DF_23x),
    O(0x47,"aget-boolean",DF_23x), O(0x48,"aget-byte",DF_23x),
    O(0x49,"aget-char",DF_23x), O(0x4a,"aget-short",DF_23x),
    O(0x4b,"aput",DF_23x), O(0x4c,"aput-wide",DF_23x), O(0x4d,"aput-object",DF_23x),
    O(0x4e,"aput-boolean",DF_23x), O(0x4f,"aput-byte",DF_23x),
    O(0x50,"aput-char",DF_23x), O(0x51,"aput-short",DF_23x),
    O(0x52,"iget",DF_22c), O(0x53,"iget-wide",DF_22c), O(0x54,"iget-object",DF_22c),
    O(0x55,"iget-boolean",DF_22c), O(0x56,"iget-byte",DF_22c),
    O(0x57,"iget-char",DF_22c), O(0x58,"iget-short",DF_22c),
    O(0x59,"iput",DF_22c), O(0x5a,"iput-wide",DF_22c), O(0x5b,"iput-object",DF_22c),
    O(0x5c,"iput-boolean",DF_22c), O(0x5d,"iput-byte",DF_22c),
    O(0x5e,"iput-char",DF_22c), O(0x5f,"iput-short",DF_22c),
    O(0x60,"sget",DF_21c), O(0x61,"sget-wide",DF_21c), O(0x62,"sget-object",DF_21c),
    O(0x63,"sget-boolean",DF_21c), O(0x64,"sget-byte",DF_21c),
    O(0x65,"sget-char",DF_21c), O(0x66,"sget-short",DF_21c),
    O(0x67,"sput",DF_21c), O(0x68,"sput-wide",DF_21c), O(0x69,"sput-object",DF_21c),
    O(0x6a,"sput-boolean",DF_21c), O(0x6b,"sput-byte",DF_21c),
    O(0x6c,"sput-char",DF_21c), O(0x6d,"sput-short",DF_21c),
    O(0x6e,"invoke-virtual",DF_35c), O(0x6f,"invoke-super",DF_35c),
    O(0x70,"invoke-direct",DF_35c), O(0x71,"invoke-static",DF_35c),
    O(0x72,"invoke-interface",DF_35c), O(0x74,"invoke-virtual/range",DF_3rc),
    O(0x75,"invoke-super/range",DF_3rc), O(0x76,"invoke-direct/range",DF_3rc),
    O(0x77,"invoke-static/range",DF_3rc), O(0x78,"invoke-interface/range",DF_3rc),
    O(0x7b,"neg-int",DF_12x), O(0x7c,"not-int",DF_12x), O(0x7d,"neg-long",DF_12x),
    O(0x7e,"not-long",DF_12x), O(0x7f,"neg-float",DF_12x),
    O(0x80,"neg-double",DF_12x), O(0x81,"int-to-long",DF_12x),
    O(0x82,"int-to-float",DF_12x), O(0x83,"int-to-double",DF_12x),
    O(0x84,"long-to-int",DF_12x), O(0x85,"long-to-float",DF_12x),
    O(0x86,"long-to-double",DF_12x), O(0x87,"float-to-int",DF_12x),
    O(0x88,"float-to-long",DF_12x), O(0x89,"float-to-double",DF_12x),
    O(0x8a,"double-to-int",DF_12x), O(0x8b,"double-to-long",DF_12x),
    O(0x8c,"double-to-float",DF_12x), O(0x8d,"int-to-byte",DF_12x),
    O(0x8e,"int-to-char",DF_12x), O(0x8f,"int-to-short",DF_12x),
    O(0x90,"add-int",DF_23x), O(0x91,"sub-int",DF_23x), O(0x92,"mul-int",DF_23x),
    O(0x93,"div-int",DF_23x), O(0x94,"rem-int",DF_23x), O(0x95,"and-int",DF_23x),
    O(0x96,"or-int",DF_23x), O(0x97,"xor-int",DF_23x), O(0x98,"shl-int",DF_23x),
    O(0x99,"shr-int",DF_23x), O(0x9a,"ushr-int",DF_23x), O(0x9b,"add-long",DF_23x),
    O(0x9c,"sub-long",DF_23x), O(0x9d,"mul-long",DF_23x), O(0x9e,"div-long",DF_23x),
    O(0x9f,"rem-long",DF_23x), O(0xa0,"and-long",DF_23x), O(0xa1,"or-long",DF_23x),
    O(0xa2,"xor-long",DF_23x), O(0xa3,"shl-long",DF_23x), O(0xa4,"shr-long",DF_23x),
    O(0xa5,"ushr-long",DF_23x), O(0xa6,"add-float",DF_23x),
    O(0xa7,"sub-float",DF_23x), O(0xa8,"mul-float",DF_23x),
    O(0xa9,"div-float",DF_23x), O(0xaa,"rem-float",DF_23x),
    O(0xab,"add-double",DF_23x), O(0xac,"sub-double",DF_23x),
    O(0xad,"mul-double",DF_23x), O(0xae,"div-double",DF_23x),
    O(0xaf,"rem-double",DF_23x), O(0xb0,"add-int/2addr",DF_12x),
    O(0xb1,"sub-int/2addr",DF_12x), O(0xb2,"mul-int/2addr",DF_12x),
    O(0xb3,"div-int/2addr",DF_12x), O(0xb4,"rem-int/2addr",DF_12x),
    O(0xb5,"and-int/2addr",DF_12x), O(0xb6,"or-int/2addr",DF_12x),
    O(0xb7,"xor-int/2addr",DF_12x), O(0xb8,"shl-int/2addr",DF_12x),
    O(0xb9,"shr-int/2addr",DF_12x), O(0xba,"ushr-int/2addr",DF_12x),
    O(0xbb,"add-long/2addr",DF_12x), O(0xbc,"sub-long/2addr",DF_12x),
    O(0xbd,"mul-long/2addr",DF_12x), O(0xbe,"div-long/2addr",DF_12x),
    O(0xbf,"rem-long/2addr",DF_12x), O(0xc0,"and-long/2addr",DF_12x),
    O(0xc1,"or-long/2addr",DF_12x), O(0xc2,"xor-long/2addr",DF_12x),
    O(0xc3,"shl-long/2addr",DF_12x), O(0xc4,"shr-long/2addr",DF_12x),
    O(0xc5,"ushr-long/2addr",DF_12x), O(0xc6,"add-float/2addr",DF_12x),
    O(0xc7,"sub-float/2addr",DF_12x), O(0xc8,"mul-float/2addr",DF_12x),
    O(0xc9,"div-float/2addr",DF_12x), O(0xca,"rem-float/2addr",DF_12x),
    O(0xcb,"add-double/2addr",DF_12x), O(0xcc,"sub-double/2addr",DF_12x),
    O(0xcd,"mul-double/2addr",DF_12x), O(0xce,"div-double/2addr",DF_12x),
    O(0xcf,"rem-double/2addr",DF_12x), O(0xd0,"add-int/lit16",DF_22s),
    O(0xd1,"rsub-int",DF_22s), O(0xd2,"mul-int/lit16",DF_22s),
    O(0xd3,"div-int/lit16",DF_22s), O(0xd4,"rem-int/lit16",DF_22s),
    O(0xd5,"and-int/lit16",DF_22s), O(0xd6,"or-int/lit16",DF_22s),
    O(0xd7,"xor-int/lit16",DF_22s), O(0xd8,"add-int/lit8",DF_22b),
    O(0xd9,"rsub-int/lit8",DF_22b), O(0xda,"mul-int/lit8",DF_22b),
    O(0xdb,"div-int/lit8",DF_22b), O(0xdc,"rem-int/lit8",DF_22b),
    O(0xdd,"and-int/lit8",DF_22b), O(0xde,"or-int/lit8",DF_22b),
    O(0xdf,"xor-int/lit8",DF_22b), O(0xe0,"shl-int/lit8",DF_22b),
    O(0xe1,"shr-int/lit8",DF_22b), O(0xe2,"ushr-int/lit8",DF_22b),
    O(0xfa,"invoke-polymorphic",DF_45cc), O(0xfb,"invoke-polymorphic/range",DF_4rcc),
    O(0xfc,"invoke-custom",DF_35c), O(0xfd,"invoke-custom/range",DF_3rc),
    O(0xfe,"const-method-handle",DF_21c), O(0xff,"const-method-type",DF_21c),
#undef O
};

typedef struct {
    Buf class_desc, name, proto, qualified;
    uint64_t index;
    uint32_t class_index, method_id, access, code_off;
    int has_code, code_invalid;
    uint16_t registers_size, ins_size, outs_size, tries_size;
    uint32_t insns_size;
    size_t code_file_off;
} DexMethodView;

typedef int (*DexMethodVisitor)(void *ctx, const DexMethodView *v);

static int bc_dex_foreach_method(const DexInfo *x, DexMethodVisitor fn, void *ctx,
                                 int *truncated)
{
    uint64_t gidx = 0;
    int stop = 0;
    if (truncated) *truncated = 0;
    for (uint32_t ci = 0; ci < x->class_defs_size && !stop; ++ci) {
        if (gidx > 200000) { if (truncated) *truncated = 1; break; }
        const uint8_t *cd = x->d + x->class_defs_off + (uint64_t)ci * 32;
        uint32_t class_idx = rex_rd32(cd);
        uint32_t cdo = rex_rd32(cd + 24);
        if (!cdo || cdo >= x->file_size) continue;
        size_t pos = cdo;
        uint64_t nsf = 0, nif = 0, ndm = 0, nvm = 0;
        if (!fmt_uleb(x->d, x->file_size, &pos, &nsf)
            || !fmt_uleb(x->d, x->file_size, &pos, &nif)
            || !fmt_uleb(x->d, x->file_size, &pos, &ndm)
            || !fmt_uleb(x->d, x->file_size, &pos, &nvm))
            continue;
        if (nsf > 1000000 || nif > 1000000 || ndm > 1000000 || nvm > 1000000)
            continue;
        int bad = 0;
        for (uint32_t pass = 0; pass < 2 && !bad; ++pass) {
            uint64_t cnt = pass ? nif : nsf;
            for (uint64_t i = 0; i < cnt; ++i) {
                uint64_t a = 0, b = 0;
                if (!fmt_uleb(x->d, x->file_size, &pos, &a)
                    || !fmt_uleb(x->d, x->file_size, &pos, &b)) { bad = 1; break; }
            }
        }
        if (bad) continue;
        DexMethodView v;
        memset(&v, 0, sizeof v);
        v.class_index = ci;
        dex_type_desc(x, class_idx, &v.class_desc);
        for (uint32_t pass = 0; pass < 2 && !stop && !bad; ++pass) {
            uint64_t cnt = pass ? nvm : ndm;
            uint32_t midx = 0;
            for (uint64_t i = 0; i < cnt; ++i) {
                uint64_t diff = 0, acc = 0, code = 0;
                if (!fmt_uleb(x->d, x->file_size, &pos, &diff)
                    || !fmt_uleb(x->d, x->file_size, &pos, &acc)
                    || !fmt_uleb(x->d, x->file_size, &pos, &code)) { bad = 1; break; }
                if (diff > UINT32_MAX - midx) { bad = 1; break; }
                midx += (uint32_t)diff;
                if (midx >= x->method_ids_size) { bad = 1; break; }
                if (gidx > 200000) { if (truncated) *truncated = 1; stop = 1; break; }
                v.index = gidx++;
                v.method_id = midx;
                v.access = (uint32_t)acc;
                v.code_off = code > UINT32_MAX ? UINT32_MAX : (uint32_t)code;
                const uint8_t *me = x->d + x->method_ids_off + (uint64_t)midx * 8;
                uint16_t cls_i = rex_rd16(me), proto_i = rex_rd16(me + 2);
                uint32_t name_i = rex_rd32(me + 4);
                buf_reset(&v.class_desc);
                buf_reset(&v.name);
                buf_reset(&v.proto);
                buf_reset(&v.qualified);
                dex_type_desc(x, cls_i, &v.class_desc);
                dex_get_string(x, name_i, &v.name);
                dex_proto_sig(x, proto_i, &v.proto);
                buf_put(&v.qualified, v.class_desc.data ? v.class_desc.data : (const uint8_t *)"",
                        v.class_desc.len);
                buf_lit(&v.qualified, "->");
                buf_put(&v.qualified, v.name.data ? v.name.data : (const uint8_t *)"",
                        v.name.len);
                buf_put(&v.qualified, v.proto.data ? v.proto.data : (const uint8_t *)"",
                        v.proto.len);
                v.has_code = 0;
                v.code_invalid = 0;
                v.registers_size = v.ins_size = v.outs_size = v.tries_size = 0;
                v.insns_size = 0;
                v.code_file_off = 0;
                if (v.code_off) {
                    if ((uint64_t)v.code_off + 16 <= x->file_size) {
                        const uint8_t *cp = x->d + v.code_off;
                        uint16_t regs = rex_rd16(cp), ins = rex_rd16(cp + 2);
                        uint16_t outs = rex_rd16(cp + 4), tries = rex_rd16(cp + 6);
                        uint32_t nins = rex_rd32(cp + 12);
                        if (nins <= (1u << 20)
                            && (uint64_t)v.code_off + 16 + (uint64_t)nins * 2 <= x->file_size) {
                            v.has_code = 1;
                            v.registers_size = regs;
                            v.ins_size = ins;
                            v.outs_size = outs;
                            v.tries_size = tries;
                            v.insns_size = nins;
                            v.code_file_off = (size_t)v.code_off + 16;
                        } else v.code_invalid = 1;
                    } else v.code_invalid = 1;
                }
                if (fn && fn(ctx, &v)) stop = 1;
                if (stop) break;
            }
        }
        free(v.class_desc.data);
        free(v.name.data);
        free(v.proto.data);
        free(v.qualified.data);
    }
    return stop;
}

static void bc_dex_cp_text(const DexInfo *x, uint8_t op, uint32_t idx, Buf *o)
{
    buf_reset(o);
    if (op == 0x1a || op == 0x1b) {
        Buf s = {0};
        if (dex_get_string(x, idx, &s))
            bc_put_quoted(o, s.data ? s.data : (const uint8_t *)"", s.len);
        else buf_lit(o, "string?");
        free(s.data);
        return;
    }
    if (op == 0xfe) {
        buf_lit(o, "method_handle#"); buf_dec(o, idx); return;
    }
    if (op == 0x1c || op == 0x1f || op == 0x20 || op == 0x22 || op == 0x23
        || op == 0x24 || op == 0x25) {
        Buf t = {0};
        if (dex_type_desc(x, idx, &t))
            buf_put(o, t.data ? t.data : (const uint8_t *)"", t.len);
        else buf_lit(o, "type?");
        free(t.data);
        return;
    }
    if (op == 0xff) {
        Buf p = {0};
        if (dex_proto_sig(x, idx, &p))
            buf_put(o, p.data ? p.data : (const uint8_t *)"", p.len);
        else buf_lit(o, "proto?");
        free(p.data);
        return;
    }
    if (op >= 0x52 && op <= 0x6d) {
        if (idx >= x->field_ids_size) { buf_lit(o, "field?"); return; }
        const uint8_t *fe = x->d + x->field_ids_off + (uint64_t)idx * 8;
        Buf cb = {0}, nb = {0}, tb = {0};
        dex_type_desc(x, rex_rd16(fe), &cb);
        dex_get_string(x, rex_rd32(fe + 4), &nb);
        dex_type_desc(x, rex_rd16(fe + 2), &tb);
        buf_put(o, cb.data ? cb.data : (const uint8_t *)"", cb.len);
        buf_lit(o, "->");
        buf_put(o, nb.data ? nb.data : (const uint8_t *)"", nb.len);
        buf_ch(o, ':');
        buf_put(o, tb.data ? tb.data : (const uint8_t *)"", tb.len);
        free(cb.data); free(nb.data); free(tb.data);
        return;
    }
    if ((op >= 0x6e && op <= 0x72) || (op >= 0x74 && op <= 0x78)
        || op == 0xfa || op == 0xfb) {
        if (idx >= x->method_ids_size) { buf_lit(o, "method?"); return; }
        const uint8_t *me = x->d + x->method_ids_off + (uint64_t)idx * 8;
        Buf cb = {0}, nb = {0}, pb = {0};
        dex_type_desc(x, rex_rd16(me), &cb);
        dex_get_string(x, rex_rd32(me + 4), &nb);
        dex_proto_sig(x, rex_rd16(me + 2), &pb);
        buf_put(o, cb.data ? cb.data : (const uint8_t *)"", cb.len);
        buf_lit(o, "->");
        buf_put(o, nb.data ? nb.data : (const uint8_t *)"", nb.len);
        buf_put(o, pb.data ? pb.data : (const uint8_t *)"", pb.len);
        free(cb.data); free(nb.data); free(pb.data);
        return;
    }
    buf_ch(o, '#'); buf_dec(o, idx);
}

static void bc_dex_fmt_args(Buf *o, const BcInsn *in, int range, int count)
{
    buf_ch(o, '{');
    if (range) {
        if (count > 0) {
            buf_lit(o, "v"); buf_dec(o, in->c);
            if (count > 1) { buf_lit(o, " .. v"); buf_dec(o, in->c + (uint32_t)count - 1); }
        }
    } else {
        uint32_t regs = in->c;
        for (int k = 0; k < count && k < 5; ++k) {
            if (k) buf_lit(o, ", ");
            buf_lit(o, "v"); buf_dec(o, (regs >> (k * 4)) & 0xf);
        }
    }
    buf_ch(o, '}');
}

static void bc_dex_format(void *ctx, const BcCode *bc, const BcInsn *in,
                          Buf *mn, Buf *ops)
{
    const DexInfo *x = ctx;
    buf_reset(mn); buf_reset(ops);
    if (in->flags & BC_IFLAG_DATA) {
        if (in->op == 0x0100) buf_lit(mn, "packed-switch-payload");
        else if (in->op == 0x0200) buf_lit(mn, "sparse-switch-payload");
        else if (in->op == 0x0300) buf_lit(mn, "fill-array-data-payload");
        else buf_lit(mn, ".data");
        buf_lit(ops, "bytes="); buf_dec(ops, in->size);
        return;
    }
    uint8_t op = in->op < 256 ? (uint8_t)in->op : 0;
    const BcDexOp *dop = &bc_dex_ops[op];
    if (!dop->mn) {
        buf_lit(mn, "op_");
        static const char hx[] = "0123456789abcdef";
        buf_ch(mn, hx[op >> 4]); buf_ch(mn, hx[op & 15]);
        return;
    }
    buf_lit(mn, dop->mn);
    switch (dop->fmt) {
    case DF_10x: break;
    case DF_12x:
        buf_lit(ops, "v"); buf_dec(ops, in->a);
        buf_lit(ops, ", v"); buf_dec(ops, in->b); break;
    case DF_11n:
        buf_lit(ops, "v"); buf_dec(ops, in->a);
        buf_lit(ops, ", #"); buf_i64(ops, in->imm); break;
    case DF_11x:
        buf_lit(ops, "v"); buf_dec(ops, in->a); break;
    case DF_10t: case DF_20t: case DF_30t:
        bc_append_label(ops, in->target); break;
    case DF_22x:
        buf_lit(ops, "v"); buf_dec(ops, in->a);
        buf_lit(ops, ", v"); buf_dec(ops, in->b); break;
    case DF_21t:
        buf_lit(ops, "v"); buf_dec(ops, in->a);
        buf_lit(ops, ", "); bc_append_label(ops, in->target); break;
    case DF_21s: case DF_21h:
        buf_lit(ops, "v"); buf_dec(ops, in->a);
        buf_lit(ops, ", #"); buf_i64(ops, in->imm); break;
    case DF_21c: {
        buf_lit(ops, "v"); buf_dec(ops, in->a); buf_lit(ops, ", ");
        Buf cp = {0}; bc_dex_cp_text(x, op, in->b, &cp);
        buf_put(ops, cp.data ? cp.data : (const uint8_t *)"", cp.len);
        free(cp.data); break;
    }
    case DF_23x:
        buf_lit(ops, "v"); buf_dec(ops, in->a);
        buf_lit(ops, ", v"); buf_dec(ops, in->b);
        buf_lit(ops, ", v"); buf_dec(ops, in->c); break;
    case DF_22b:
        buf_lit(ops, "v"); buf_dec(ops, in->a);
        buf_lit(ops, ", v"); buf_dec(ops, in->b);
        buf_lit(ops, ", #"); buf_i64(ops, in->imm); break;
    case DF_22t:
        buf_lit(ops, "v"); buf_dec(ops, in->a);
        buf_lit(ops, ", v"); buf_dec(ops, in->b);
        buf_lit(ops, ", "); bc_append_label(ops, in->target); break;
    case DF_22s:
        buf_lit(ops, "v"); buf_dec(ops, in->a);
        buf_lit(ops, ", v"); buf_dec(ops, in->b);
        buf_lit(ops, ", #"); buf_i64(ops, in->imm); break;
    case DF_22c: {
        buf_lit(ops, "v"); buf_dec(ops, in->a);
        buf_lit(ops, ", v"); buf_dec(ops, in->b); buf_lit(ops, ", ");
        Buf cp = {0}; bc_dex_cp_text(x, op, in->c, &cp);
        buf_put(ops, cp.data ? cp.data : (const uint8_t *)"", cp.len);
        free(cp.data); break;
    }
    case DF_32x:
        buf_lit(ops, "v"); buf_dec(ops, in->a);
        buf_lit(ops, ", v"); buf_dec(ops, in->b); break;
    case DF_31i:
        buf_lit(ops, "v"); buf_dec(ops, in->a);
        buf_lit(ops, ", #"); buf_i64(ops, in->imm); break;
    case DF_31t:
        buf_lit(ops, "v"); buf_dec(ops, in->a);
        if (op == 0x2b || op == 0x2c) {
            buf_lit(ops, ", default "); bc_append_label(ops, in->target);
            buf_lit(ops, ", cases="); buf_dec(ops, in->sw_n);
        } else {
            int64_t p = (int64_t)in->off + in->imm * 2;
            buf_lit(ops, ", payload@");
            if (p >= 0) buf_hex(ops, (uint64_t)p); else buf_i64(ops, p);
        }
        break;
    case DF_31c: {
        buf_lit(ops, "v"); buf_dec(ops, in->a); buf_lit(ops, ", ");
        Buf cp = {0}; bc_dex_cp_text(x, op, in->b, &cp);
        buf_put(ops, cp.data ? cp.data : (const uint8_t *)"", cp.len);
        free(cp.data); break;
    }
    case DF_35c: case DF_3rc: {
        bc_dex_fmt_args(ops, in, dop->fmt == DF_3rc, (int)in->b);
        buf_lit(ops, ", ");
        Buf cp = {0};
        if (op == 0xfc || op == 0xfd) {
            buf_lit(&cp, "call_site#"); buf_dec(&cp, in->a);
        } else bc_dex_cp_text(x, op, in->a, &cp);
        buf_put(ops, cp.data ? cp.data : (const uint8_t *)"", cp.len);
        free(cp.data); break;
    }
    case DF_45cc: case DF_4rcc: {
        bc_dex_fmt_args(ops, in, dop->fmt == DF_4rcc, (int)in->b);
        buf_lit(ops, ", ");
        Buf cp = {0}; bc_dex_cp_text(x, op, in->a, &cp);
        buf_put(ops, cp.data ? cp.data : (const uint8_t *)"", cp.len);
        free(cp.data);
        if (in->imm) { buf_lit(ops, ", proto#"); buf_dec(ops, (uint64_t)in->imm); }
        break;
    }
    case DF_51l:
        buf_lit(ops, "v"); buf_dec(ops, in->a);
        buf_lit(ops, ", #"); buf_i64(ops, in->imm); buf_ch(ops, 'L'); break;
    default: break;
    }
    (void)bc;
}

typedef struct { uint32_t start, end, magic; } BcDexPayload;

typedef struct {
    const uint8_t *cu;
    uint32_t nunits;
    BcCode *bc;
    BcDexPayload payloads[64];
    size_t npayloads;
} BcDexDec;

static uint16_t bc_dex_unit(const BcDexDec *d, uint32_t u)
{
    return u < d->nunits ? rex_rd16(d->cu + (size_t)u * 2) : 0;
}

static void bc_dex_mark(BcDexDec *d, uint32_t s, uint32_t e, uint32_t magic)
{
    if (d->npayloads >= 64 || s >= d->nunits) return;
    if (e > d->nunits) e = d->nunits;
    for (size_t i = 0; i < d->npayloads; ++i)
        if (d->payloads[i].start == s) return;
    d->payloads[d->npayloads++] = (BcDexPayload){ s, e, magic };
}

static int bc_dex_sleb(const uint8_t *p, size_t sz, size_t *pos, int64_t *out)
{
    int64_t v = 0;
    unsigned shift = 0;
    for (int i = 0; i < 5; ++i) {
        if (*pos >= sz) return 0;
        uint8_t b = p[(*pos)++];
        v |= (int64_t)(b & 0x7f) << shift;
        shift += 7;
        if (!(b & 0x80)) {
            if (shift < 64 && (b & 0x40)) v |= -(1LL << shift);
            *out = v;
            return 1;
        }
    }
    return 0;
}

static void bc_dex_parse_switch(BcDexDec *d, uint32_t cur, uint8_t op,
                                BcInsn *in, int *ok)
{
    int64_t pu = (int64_t)cur + (int32_t)in->imm;
    uint32_t sw_start = (uint32_t)d->bc->nsw;
    if (pu < 0 || pu >= (int64_t)d->nunits) { d->bc->decode_errors++; return; }
    uint32_t p = (uint32_t)pu;
    uint16_t magic = bc_dex_unit(d, p);
    if (op == 0x2b && magic == 0x0100) {
        if (p + 4 > d->nunits) { d->bc->decode_errors++; return; }
        uint32_t n = bc_dex_unit(d, p + 1);
        if (n > 4096 || (uint64_t)p + 4 + (uint64_t)n * 2 > d->nunits) {
            d->bc->decode_errors++; return;
        }
        int32_t first = (int32_t)((uint32_t)bc_dex_unit(d, p + 2)
                                  | ((uint32_t)bc_dex_unit(d, p + 3) << 16));
        for (uint32_t k = 0; k < n; ++k) {
            uint32_t off = (uint32_t)bc_dex_unit(d, p + 4 + k * 2)
                         | ((uint32_t)bc_dex_unit(d, p + 5 + k * 2) << 16);
            int64_t tgt = ((int64_t)cur + (int32_t)off) * 2;
            if (tgt > INT32_MAX) tgt = INT32_MAX;
            if (tgt < INT32_MIN) tgt = INT32_MIN;
            if (!bc_add_switch(d->bc, (int64_t)first + k, (int32_t)tgt)) { *ok = 0; break; }
        }
        if (!*ok) { d->bc->nsw = sw_start; return; }
        in->sw_off = sw_start;
        in->sw_n = (uint16_t)(d->bc->nsw - sw_start);
        bc_dex_mark(d, p, p + 4 + n * 2, 0x0100);
    } else if (op == 0x2c && magic == 0x0200) {
        if (p + 2 > d->nunits) { d->bc->decode_errors++; return; }
        uint32_t n = bc_dex_unit(d, p + 1);
        if (n > 4096 || (uint64_t)p + 2 + (uint64_t)n * 4 > d->nunits) {
            d->bc->decode_errors++; return;
        }
        for (uint32_t k = 0; k < n; ++k) {
            uint32_t ko = (uint32_t)bc_dex_unit(d, p + 2 + k * 2)
                        | ((uint32_t)bc_dex_unit(d, p + 3 + k * 2) << 16);
            uint32_t to = (uint32_t)bc_dex_unit(d, p + 2 + n * 2 + k * 2)
                        | ((uint32_t)bc_dex_unit(d, p + 3 + n * 2 + k * 2) << 16);
            int64_t tgt = ((int64_t)cur + (int32_t)to) * 2;
            if (tgt > INT32_MAX) tgt = INT32_MAX;
            if (tgt < INT32_MIN) tgt = INT32_MIN;
            if (!bc_add_switch(d->bc, (int32_t)ko, (int32_t)tgt)) { *ok = 0; break; }
        }
        if (!*ok) { d->bc->nsw = sw_start; return; }
        in->sw_off = sw_start;
        in->sw_n = (uint16_t)(d->bc->nsw - sw_start);
        bc_dex_mark(d, p, p + 2 + n * 4, 0x0200);
    } else d->bc->decode_errors++;
}

static int bc_dex_decode(const DexInfo *x, const DexMethodView *v, BcCode *bc)
{
    memset(bc, 0, sizeof *bc);
    if (!v->has_code || v->code_file_off > x->sz
        || (uint64_t)v->insns_size * 2 > x->sz - v->code_file_off)
        return 0;
    const uint8_t *code = x->d + v->code_file_off;
    uint32_t nunits = v->insns_size;
    bc->code = code;
    bc->code_len = (size_t)nunits * 2;
    bc->max_stack = v->registers_size;
    bc->max_locals = v->registers_size;
    BcDexDec d;
    memset(&d, 0, sizeof d);
    d.cu = code; d.nunits = nunits; d.bc = bc;
    uint32_t cur = 0;
    while (cur < nunits) {
        int in_payload = 0;
        for (size_t i = 0; i < d.npayloads; ++i) {
            if (cur >= d.payloads[i].start && cur < d.payloads[i].end) {
                if (cur == d.payloads[i].start) {
                    BcInsn *pi = bc_add_insn(bc);
                    if (!pi) break;
                    pi->off = cur * 2;
                    pi->size = (d.payloads[i].end - cur) * 2;
                    pi->op = d.payloads[i].magic;
                    pi->flags |= BC_IFLAG_DATA;
                    pi->flow = BC_FLOW_STOP;
                    pi->target = -1;
                }
                cur = d.payloads[i].end;
                in_payload = 1;
                break;
            }
        }
        if (in_payload) continue;
        uint16_t u0 = bc_dex_unit(&d, cur);
        uint8_t op = (uint8_t)(u0 & 0xff);
        const BcDexOp *dop = &bc_dex_ops[op];
        if (!dop->mn) { bc->decode_errors++; bc->stop_reason = "invalid_opcode"; break; }
        uint32_t units = 1;
        BcInsn in;
        memset(&in, 0, sizeof in);
        in.op = op; in.target = -1;
        int ok = 1;
        switch (dop->fmt) {
        case DF_10x: break;
        case DF_12x: in.a = (u0 >> 8) & 0xf; in.b = (u0 >> 12) & 0xf; break;
        case DF_11n:
            in.a = (u0 >> 8) & 0xf;
            in.imm = (int8_t)((u0 >> 12) & 0xf);
            if (in.imm >= 8) in.imm -= 16;
            break;
        case DF_11x: in.a = (u0 >> 8) & 0xff; break;
        case DF_10t:
            in.imm = (int8_t)(u0 >> 8);
            in.target = (int32_t)((int64_t)cur + in.imm) * 2;
            break;
        case DF_20t:
            units = 2;
            if (cur + units > nunits) { ok = 0; break; }
            in.imm = (int16_t)bc_dex_unit(&d, cur + 1);
            in.target = (int32_t)((int64_t)cur + in.imm) * 2;
            break;
        case DF_30t:
            units = 3;
            if (cur + units > nunits) { ok = 0; break; }
            in.imm = (int32_t)((uint32_t)bc_dex_unit(&d, cur + 1)
                               | ((uint32_t)bc_dex_unit(&d, cur + 2) << 16));
            in.target = (int32_t)((int64_t)cur + in.imm) * 2;
            break;
        case DF_22x:
            units = 2;
            if (cur + units > nunits) { ok = 0; break; }
            in.a = (u0 >> 8) & 0xff;
            in.b = bc_dex_unit(&d, cur + 1);
            break;
        case DF_21t:
            units = 2;
            if (cur + units > nunits) { ok = 0; break; }
            in.a = (u0 >> 8) & 0xff;
            in.imm = (int16_t)bc_dex_unit(&d, cur + 1);
            in.target = (int32_t)((int64_t)cur + in.imm) * 2;
            break;
        case DF_21s:
            units = 2;
            if (cur + units > nunits) { ok = 0; break; }
            in.a = (u0 >> 8) & 0xff;
            in.imm = (int16_t)bc_dex_unit(&d, cur + 1);
            break;
        case DF_21h: {
            units = 2;
            if (cur + units > nunits) { ok = 0; break; }
            in.a = (u0 >> 8) & 0xff;
            uint16_t hi = bc_dex_unit(&d, cur + 1);
            in.imm = op == 0x19 ? (int64_t)(int16_t)hi * 281474976710656LL
                                : (int32_t)((uint32_t)hi << 16);
            break;
        }
        case DF_21c:
            units = 2;
            if (cur + units > nunits) { ok = 0; break; }
            in.a = (u0 >> 8) & 0xff;
            in.b = bc_dex_unit(&d, cur + 1);
            break;
        case DF_23x:
            units = 2;
            if (cur + units > nunits) { ok = 0; break; }
            in.a = (u0 >> 8) & 0xff;
            {
                uint16_t u1 = bc_dex_unit(&d, cur + 1);
                in.b = u1 & 0xff; in.c = (u1 >> 8) & 0xff;
            }
            break;
        case DF_22b:
            units = 2;
            if (cur + units > nunits) { ok = 0; break; }
            in.a = (u0 >> 8) & 0xff;
            {
                uint16_t u1 = bc_dex_unit(&d, cur + 1);
                in.b = u1 & 0xff; in.imm = (int8_t)(u1 >> 8);
            }
            break;
        case DF_22t:
            units = 2;
            if (cur + units > nunits) { ok = 0; break; }
            in.a = (u0 >> 8) & 0xf; in.b = (u0 >> 12) & 0xf;
            in.imm = (int16_t)bc_dex_unit(&d, cur + 1);
            in.target = (int32_t)((int64_t)cur + in.imm) * 2;
            break;
        case DF_22s:
            units = 2;
            if (cur + units > nunits) { ok = 0; break; }
            in.a = (u0 >> 8) & 0xf; in.b = (u0 >> 12) & 0xf;
            in.imm = (int16_t)bc_dex_unit(&d, cur + 1);
            break;
        case DF_22c:
            units = 2;
            if (cur + units > nunits) { ok = 0; break; }
            in.a = (u0 >> 8) & 0xf; in.b = (u0 >> 12) & 0xf;
            in.c = bc_dex_unit(&d, cur + 1);
            break;
        case DF_32x:
            units = 3;
            if (cur + units > nunits) { ok = 0; break; }
            in.a = bc_dex_unit(&d, cur + 1);
            in.b = bc_dex_unit(&d, cur + 2);
            break;
        case DF_31i:
            units = 3;
            if (cur + units > nunits) { ok = 0; break; }
            in.a = (u0 >> 8) & 0xff;
            in.imm = (int32_t)((uint32_t)bc_dex_unit(&d, cur + 1)
                               | ((uint32_t)bc_dex_unit(&d, cur + 2) << 16));
            break;
        case DF_31t:
            units = 3;
            if (cur + units > nunits) { ok = 0; break; }
            in.a = (u0 >> 8) & 0xff;
            in.imm = (int32_t)((uint32_t)bc_dex_unit(&d, cur + 1)
                               | ((uint32_t)bc_dex_unit(&d, cur + 2) << 16));
            break;
        case DF_31c:
            units = 3;
            if (cur + units > nunits) { ok = 0; break; }
            in.a = (u0 >> 8) & 0xff;
            in.b = (uint32_t)bc_dex_unit(&d, cur + 1)
                 | ((uint32_t)bc_dex_unit(&d, cur + 2) << 16);
            break;
        case DF_35c:
            units = 3;
            if (cur + units > nunits) { ok = 0; break; }
            {
                uint16_t u1 = bc_dex_unit(&d, cur + 1);
                uint16_t u2 = bc_dex_unit(&d, cur + 2);
                in.a = u1;
                in.b = (u0 >> 12) & 0xf;
                in.c = (u2 & 0xf) | (((u2 >> 4) & 0xf) << 4)
                     | (((u2 >> 8) & 0xf) << 8)
                     | (((u2 >> 12) & 0xf) << 12)
                     | (((uint32_t)((u0 >> 8) & 0xf)) << 16);
            }
            break;
        case DF_3rc:
            units = 3;
            if (cur + units > nunits) { ok = 0; break; }
            in.a = bc_dex_unit(&d, cur + 1);
            in.b = (u0 >> 8) & 0xff;
            in.c = bc_dex_unit(&d, cur + 2);
            break;
        case DF_45cc:
            units = 4;
            if (cur + units > nunits) { ok = 0; break; }
            {
                uint16_t u1 = bc_dex_unit(&d, cur + 1);
                uint16_t u2 = bc_dex_unit(&d, cur + 2);
                uint16_t u3 = bc_dex_unit(&d, cur + 3);
                in.a = u1; in.b = (u0 >> 12) & 0xf;
                in.c = (u2 & 0xf) | (((u2 >> 4) & 0xf) << 4)
                     | (((u2 >> 8) & 0xf) << 8)
                     | (((u2 >> 12) & 0xf) << 12)
                     | (((uint32_t)((u0 >> 8) & 0xf)) << 16);
                in.imm = u3;
            }
            break;
        case DF_4rcc:
            units = 4;
            if (cur + units > nunits) { ok = 0; break; }
            in.a = bc_dex_unit(&d, cur + 1);
            in.b = (u0 >> 8) & 0xff;
            in.c = bc_dex_unit(&d, cur + 2);
            in.imm = bc_dex_unit(&d, cur + 3);
            break;
        case DF_51l:
            units = 5;
            if (cur + units > nunits) { ok = 0; break; }
            in.a = (u0 >> 8) & 0xff;
            in.imm = (int64_t)((uint64_t)bc_dex_unit(&d, cur + 1)
                     | ((uint64_t)bc_dex_unit(&d, cur + 2) << 16)
                     | ((uint64_t)bc_dex_unit(&d, cur + 3) << 32)
                     | ((uint64_t)bc_dex_unit(&d, cur + 4) << 48));
            break;
        default: ok = 0; break;
        }
        if (!ok) { bc->decode_errors++; bc->stop_reason = "truncated"; break; }
        in.off = cur * 2;
        in.size = units * 2;
        if (op >= 0x32 && op <= 0x3d) in.flow = BC_FLOW_COND;
        else if (op == 0x28 || op == 0x29 || op == 0x2a) in.flow = BC_FLOW_GOTO;
        else if ((op >= 0x0e && op <= 0x11)) in.flow = BC_FLOW_RETURN;
        else if (op == 0x27) in.flow = BC_FLOW_THROW;
        else if (op == 0x2b || op == 0x2c) {
            in.flow = BC_FLOW_SWITCH;
            in.target = (int32_t)((uint64_t)(cur + units) * 2);
            bc_dex_parse_switch(&d, cur, op, &in, &ok);
            if (!ok) break;
        } else if (op == 0x26) {
            int64_t pu = (int64_t)cur + (int32_t)in.imm;
            if (pu >= 0 && pu < (int64_t)nunits) {
                uint32_t p = (uint32_t)pu;
                if (bc_dex_unit(&d, p) == 0x0300 && p + 4 <= nunits) {
                    uint32_t ew = bc_dex_unit(&d, p + 1);
                    uint32_t cnt = (uint32_t)bc_dex_unit(&d, p + 2)
                                 | ((uint32_t)bc_dex_unit(&d, p + 3) << 16);
                    uint64_t bytes = (uint64_t)ew * cnt;
                    uint64_t punits = 4 + (bytes + 1) / 2;
                    if (punits <= 100000 && p + punits <= nunits)
                        bc_dex_mark(&d, p, (uint32_t)(p + punits), 0x0300);
                }
            }
        }
        BcInsn *dst = bc_add_insn(bc);
        if (!dst) break;
        *dst = in;
        cur += units;
    }
    if (!bc->stop_reason)
        bc->stop_reason = bc->truncated ? "instruction_limit" : "complete";
    if (v->tries_size) {
        size_t try_off = v->code_file_off + (size_t)nunits * 2;
        if ((nunits & 1)) try_off += 2;
        if (try_off <= x->sz && (uint64_t)v->tries_size * 8 <= x->sz - try_off) {
            size_t hbase = try_off + (size_t)v->tries_size * 8;
            for (uint16_t ti = 0; ti < v->tries_size && ti < 64; ++ti) {
                const uint8_t *tp = x->d + try_off + (size_t)ti * 8;
                uint32_t start = rex_rd32(tp);
                uint16_t count = rex_rd16(tp + 4), hoff = rex_rd16(tp + 6);
                if (start > nunits || count > nunits - start) continue;
                size_t hp = hbase + hoff;
                int64_t sz = 0;
                if (!bc_dex_sleb(x->d, x->sz, &hp, &sz)) continue;
                int64_t n = sz;
                int catch_all = sz <= 0;
                if (n < 0) n = -n;
                if (n > 16) continue;
                for (int64_t k = 0; k < n; ++k) {
                    uint64_t type_i = 0, addr = 0;
                    if (!fmt_uleb(x->d, x->sz, &hp, &type_i)
                        || !fmt_uleb(x->d, x->sz, &hp, &addr)) { n = -1; break; }
                    if (addr < nunits) {
                        if (!bc_add_handler(bc, start * 2, (start + count) * 2,
                                            (uint32_t)(addr * 2), (int32_t)type_i, 0))
                            break;
                    }
                }
                if (n < 0) continue;
                if (catch_all) {
                    uint64_t addr = 0;
                    if (fmt_uleb(x->d, x->sz, &hp, &addr) && addr < nunits)
                        bc_add_handler(bc, start * 2, (start + count) * 2,
                                       (uint32_t)(addr * 2), -1, 1);
                }
            }
        }
    }
    return 1;
}

static void bc_dex_call_expr(const DexInfo *x, uint8_t op, const BcInsn *in, Buf *out)
{
    buf_reset(out);
    int range = (op == 0x25 || op == 0x74 || op == 0x75 || op == 0x76
                 || op == 0x77 || op == 0x78 || op == 0xfb || op == 0xfd);
    if (op == 0xfc || op == 0xfd) {
        buf_lit(out, "invoke_custom#"); buf_dec(out, in->a); buf_ch(out, '(');
    } else if (op == 0x24 || op == 0x25) {
        Buf t = {0};
        dex_type_desc(x, in->a, &t);
        buf_lit(out, "new ");
        buf_put(out, t.data ? t.data : (const uint8_t *)"", t.len);
        buf_lit(out, "[]{");
        free(t.data);
    } else if (in->a < x->method_ids_size) {
        const uint8_t *me = x->d + x->method_ids_off + (uint64_t)in->a * 8;
        Buf cb = {0}, nb = {0};
        dex_type_desc(x, rex_rd16(me), &cb);
        dex_get_string(x, rex_rd32(me + 4), &nb);
        const uint8_t *cls = cb.data ? cb.data : (const uint8_t *)"";
        size_t clen = cb.len;
        if (clen > 1 && cls[0] == 'L') { cls++; clen--; }
        if (clen > 0 && cls[clen - 1] == ';') clen--;
        buf_put(out, cls, clen);
        buf_ch(out, '.');
        buf_put(out, nb.data ? nb.data : (const uint8_t *)"", nb.len);
        buf_ch(out, '(');
        free(cb.data); free(nb.data);
    } else buf_lit(out, "call(");
    int n = (int)in->b;
    if (range) {
        if (n > 0) {
            buf_lit(out, "v"); buf_dec(out, in->c);
            if (n > 1) { buf_lit(out, " .. v"); buf_dec(out, in->c + (uint32_t)n - 1); }
        }
    } else {
        for (int k = 0; k < n && k < 5; ++k) {
            if (k) buf_lit(out, ", ");
            buf_lit(out, "v"); buf_dec(out, (in->c >> (k * 4)) & 0xf);
        }
    }
    buf_ch(out, ')');
}

static void bc_dex_pseudo(void *ctx, const BcCode *bc, const BcCfg *cfg,
                          BcLineWriter *lw)
{
    const DexInfo *x = ctx;
    Buf line = {0}, tmp = {0}, call = {0}, pend = {0};
    for (size_t bi = 0; bi < cfg->nblocks && !lw->truncated; ++bi) {
        const BcBlock *blk = &cfg->blocks[bi];
        const BcInsn *first = &bc->ins[blk->start];
        if (cfg->labeled[bi]) {
            buf_reset(&line);
            bc_append_label(&line, (int32_t)first->off);
            buf_ch(&line, ':');
            bc_lw_line(lw, first->off, line.data, line.len);
            if (lw->truncated) break;
        }
        int has_pend = 0;
        uint32_t pend_off = 0;
        for (uint32_t ii = blk->start; ii <= blk->end && !lw->truncated; ++ii) {
            const BcInsn *in = &bc->ins[ii];
            uint8_t op = in->op < 256 ? (uint8_t)in->op : 0;
            uint32_t off = in->off;
            if (in->flags & BC_IFLAG_DATA) continue;
            int is_res = (op == 0x0a || op == 0x0b || op == 0x0c);
            if (has_pend && !is_res) {
                buf_reset(&line);
                buf_put(&line, pend.data ? pend.data : (const uint8_t *)"", pend.len);
                buf_ch(&line, ';');
                bc_lw_line(lw, pend_off, line.data, line.len);
                has_pend = 0;
            }
            if (has_pend && is_res) {
                buf_reset(&line);
                buf_lit(&line, "v"); buf_dec(&line, in->a);
                buf_lit(&line, " = ");
                buf_put(&line, pend.data ? pend.data : (const uint8_t *)"", pend.len);
                buf_ch(&line, ';');
                bc_lw_line(lw, off, line.data, line.len);
                has_pend = 0;
                continue;
            }
            int emit_assign = 0;
            buf_reset(&line);
            if (op == 0x00) continue;
            else if (op == 0x0e) buf_lit(&line, "return;");
            else if (op == 0x0f || op == 0x10 || op == 0x11) {
                buf_lit(&line, "return v"); buf_dec(&line, in->a); buf_ch(&line, ';');
            } else if (op >= 0x12 && op <= 0x19) {
                buf_lit(&line, "v"); buf_dec(&line, in->a);
                buf_lit(&line, " = "); buf_i64(&line, in->imm);
                if (op >= 0x16) buf_ch(&line, 'L');
                buf_ch(&line, ';');
            } else if ((op >= 0x01 && op <= 0x09)) {
                buf_lit(&line, "v"); buf_dec(&line, in->a);
                buf_lit(&line, " = v"); buf_dec(&line, in->b); buf_ch(&line, ';');
            } else if (op == 0x0d) {
                buf_lit(&line, "v"); buf_dec(&line, in->a);
                buf_lit(&line, " = exception;");
            } else if (op >= 0x1a && op <= 0x23) {
                buf_lit(&line, "v"); buf_dec(&line, in->a);
                buf_lit(&line, " = ");
                bc_dex_cp_text(x, op == 0x20 ? 0 : op, op == 0x20 ? in->c : in->b, &tmp);
                if (op == 0x1f) {
                    buf_ch(&line, '('); buf_put(&line, tmp.data, tmp.len);
                    buf_lit(&line, ")v"); buf_dec(&line, in->a);
                } else if (op == 0x20) {
                    buf_lit(&line, "v"); buf_dec(&line, in->b);
                    buf_lit(&line, " instanceof "); buf_put(&line, tmp.data, tmp.len);
                } else if (op == 0x21) {
                    buf_lit(&line, "v"); buf_dec(&line, in->b); buf_lit(&line, ".length");
                } else if (op == 0x23) {
                    buf_lit(&line, "new "); buf_put(&line, tmp.data, tmp.len);
                    buf_lit(&line, "[v"); buf_dec(&line, in->b); buf_ch(&line, ']');
                } else {
                    buf_put(&line, tmp.data, tmp.len);
                    if (op == 0x1c) buf_lit(&line, ".class");
                }
                buf_ch(&line, ';');
            } else if (op == 0x1d || op == 0x1e) {
                buf_lit(&line, op == 0x1d ? "monitor_enter(v" : "monitor_exit(v");
                buf_dec(&line, in->a); buf_lit(&line, ");");
            } else if (op == 0x27) {
                buf_lit(&line, "throw v"); buf_dec(&line, in->a); buf_ch(&line, ';');
            } else if (op == 0x28 || op == 0x29 || op == 0x2a) {
                if (has_pend) {
                    buf_reset(&line);
                    buf_put(&line, pend.data, pend.len); buf_ch(&line, ';');
                    bc_lw_line(lw, pend_off, line.data, line.len);
                    has_pend = 0;
                    buf_reset(&line);
                }
                buf_lit(&line, "goto "); bc_append_label(&line, in->target); buf_ch(&line, ';');
            } else if (op == 0x2b || op == 0x2c) {
                if (has_pend) {
                    buf_reset(&line);
                    buf_put(&line, pend.data, pend.len); buf_ch(&line, ';');
                    bc_lw_line(lw, pend_off, line.data, line.len);
                    has_pend = 0;
                    buf_reset(&line);
                }
                buf_lit(&line, "switch (v"); buf_dec(&line, in->a); buf_lit(&line, ") {");
                bc_lw_line(lw, off, line.data, line.len);
                for (uint16_t k = 0; k < in->sw_n && !lw->truncated; ++k) {
                    uint32_t si = in->sw_off + k;
                    if (si >= bc->nsw) break;
                    buf_reset(&line);
                    buf_lit(&line, "case "); buf_i64(&line, bc->sw[si].key);
                    buf_lit(&line, ": goto "); bc_append_label(&line, bc->sw[si].target);
                    buf_ch(&line, ';');
                    bc_lw_line(lw, off, line.data, line.len);
                }
                if (!lw->truncated) {
                    buf_reset(&line);
                    buf_lit(&line, "default: goto "); bc_append_label(&line, in->target);
                    buf_ch(&line, ';');
                    bc_lw_line(lw, off, line.data, line.len);
                    bc_lw_lit(lw, off, "}");
                }
                continue;
            } else if (op >= 0x32 && op <= 0x37) {
                static const char *const c[] = { " == ", " != ", " < ", " >= ", " > ", " <= " };
                buf_lit(&line, "if (v"); buf_dec(&line, in->a);
                buf_lit(&line, c[op - 0x32]);
                buf_lit(&line, "v"); buf_dec(&line, in->b);
                buf_lit(&line, ") goto "); bc_append_label(&line, in->target);
                buf_ch(&line, ';');
            } else if (op >= 0x38 && op <= 0x3d) {
                static const char *const c[] = { " == 0", " != 0", " < 0", " >= 0", " > 0", " <= 0" };
                buf_lit(&line, "if (v"); buf_dec(&line, in->a);
                buf_lit(&line, c[op - 0x38]);
                buf_lit(&line, ") goto "); bc_append_label(&line, in->target);
                buf_ch(&line, ';');
            } else if (op >= 0x44 && op <= 0x4a) {
                buf_lit(&line, "v"); buf_dec(&line, in->a);
                buf_lit(&line, " = v"); buf_dec(&line, in->b);
                buf_lit(&line, "[v"); buf_dec(&line, in->c); buf_lit(&line, "];");
            } else if (op >= 0x4b && op <= 0x51) {
                buf_lit(&line, "v"); buf_dec(&line, in->b);
                buf_lit(&line, "[v"); buf_dec(&line, in->c);
                buf_lit(&line, "] = v"); buf_dec(&line, in->a); buf_ch(&line, ';');
            } else if ((op >= 0x52 && op <= 0x6d)) {
                int is_get = (op <= 0x58) || (op >= 0x60 && op <= 0x66);
                uint32_t fi = (op >= 0x60) ? in->b : in->c;
                buf_reset(&tmp);
                bc_dex_cp_text(x, 0x60, fi, &tmp);
                const uint8_t *base = tmp.data ? tmp.data : (const uint8_t *)"";
                const uint8_t *arrow = tmp.len >= 2 ? memmem(base, tmp.len, "->", 2) : NULL;
                const uint8_t *nm = arrow ? arrow + 2 : base;
                size_t nl = arrow ? tmp.len - (size_t)(nm - base) : tmp.len;
                if (is_get) {
                    buf_lit(&line, "v"); buf_dec(&line, in->a); buf_lit(&line, " = ");
                    if (op < 0x60) { buf_lit(&line, "v"); buf_dec(&line, in->b); buf_lit(&line, "->"); }
                    else { buf_put(&line, base, (size_t)(nm - base)); }
                    if (nm && nl) buf_put(&line, nm, nl); else buf_lit(&line, "field");
                } else {
                    if (op < 0x67) { buf_lit(&line, "v"); buf_dec(&line, in->b); buf_lit(&line, "->"); }
                    else buf_put(&line, base, (size_t)(nm - base));
                    if (nm && nl) buf_put(&line, nm, nl); else buf_lit(&line, "field");
                    buf_lit(&line, " = v"); buf_dec(&line, in->a);
                }
                buf_ch(&line, ';');
            } else if ((op >= 0x6e && op <= 0x72) || (op >= 0x74 && op <= 0x78)
                       || op == 0xfa || op == 0xfb || op == 0xfc || op == 0xfd
                       || op == 0x24 || op == 0x25) {
                bc_dex_call_expr(x, op, in, &call);
                bc_expr_clamp(&call);
                int ret_void = 0;
                if (op >= 0x6e && op <= 0x78 && op != 0x73 && in->a < x->method_ids_size) {
                    const uint8_t *me = x->d + x->method_ids_off + (uint64_t)in->a * 8;
                    Buf pb = {0};
                    if (dex_proto_sig(x, rex_rd16(me + 2), &pb) && pb.len)
                        ret_void = pb.data[pb.len - 1] == 'V';
                    free(pb.data);
                }
                if (ret_void) {
                    buf_put(&line, call.data ? call.data : (const uint8_t *)"", call.len);
                    buf_ch(&line, ';');
                } else {
                    buf_reset(&pend);
                    buf_put(&pend, call.data ? call.data : (const uint8_t *)"", call.len);
                    pend_off = off;
                    has_pend = 1;
                    continue;
                }
            } else if (op >= 0x7b && op <= 0x8f) {
                static const char *const un[] = {
                    "-", "~", "-", "~", "-", "-", "(long)", "(float)", "(double)",
                    "(int)", "(float)", "(double)", "(int)", "(long)", "(double)",
                    "(int)", "(long)", "(float)", "(byte)", "(char)", "(short)"
                };
                buf_lit(&line, "v"); buf_dec(&line, in->a);
                buf_lit(&line, " = "); buf_lit(&line, un[op - 0x7b]);
                buf_lit(&line, "v"); buf_dec(&line, in->b); buf_ch(&line, ';');
            } else if ((op >= 0x90 && op <= 0xaf) || (op >= 0xb0 && op <= 0xcf)) {
                static const char *const bin[] = {
                    " + ", " - ", " * ", " / ", " % ", " & ", " | ", " ^ ",
                    " << ", " >> ", " >>> ", " + ", " - ", " * ", " / ", " % ",
                    " & ", " | ", " ^ ", " << ", " >> ", " >>> "
                };
                int two = (op >= 0xb0 && op <= 0xcf);
                int idx;
                if (op <= 0x9a) idx = op - 0x90;
                else if (op <= 0xa5) idx = 11 + (op - 0x9b);
                else if (op <= 0xaa) idx = op - 0xa6;
                else if (op <= 0xaf) idx = 5 + (op - 0xab);
                else if (op <= 0xba) idx = op - 0xb0;
                else if (op <= 0xc5) idx = 11 + (op - 0xbb);
                else if (op <= 0xca) idx = op - 0xc6;
                else idx = 5 + (op - 0xcb);
                (void)two;
                buf_lit(&line, "v"); buf_dec(&line, in->a);
                buf_lit(&line, " = (v"); buf_dec(&line, two ? in->a : in->b);
                buf_lit(&line, bin[idx % 22]);
                buf_lit(&line, "v"); buf_dec(&line, two ? in->b : in->c);
                buf_lit(&line, ");");
            } else if (op >= 0xd0 && op <= 0xe2) {
                static const char *const ops[] = {
                    " + ", " - ", " * ", " / ", " % ", " & ", " | ", " ^ ",
                    " << ", " >> ", " >>> "
                };
                int idx = op <= 0xd7 ? (int)(op - 0xd0) : (int)(op - 0xd8);
                buf_lit(&line, "v"); buf_dec(&line, in->a);
                if (op == 0xd1 || op == 0xd9) {
                    buf_lit(&line, " = ("); buf_i64(&line, in->imm);
                    buf_lit(&line, " - v"); buf_dec(&line, in->b);
                } else {
                    buf_lit(&line, " = (v"); buf_dec(&line, in->b);
                    buf_lit(&line, ops[idx % 11]); buf_i64(&line, in->imm);
                }
                buf_lit(&line, ");");
            } else {
                const BcDexOp *dop = &bc_dex_ops[op];
                buf_lit(&line, "/* ");
                buf_lit(&line, dop->mn ? dop->mn : "unknown");
                buf_lit(&line, " */");
            }
            if (!emit_assign) bc_lw_line(lw, off, line.data, line.len);
        }
        if (has_pend && !lw->truncated) {
            buf_reset(&line);
            buf_put(&line, pend.data ? pend.data : (const uint8_t *)"", pend.len);
            buf_ch(&line, ';');
            bc_lw_line(lw, pend_off, line.data, line.len);
        }
    }
    free(line.data); free(tmp.data); free(call.data); free(pend.data);
}

static void bc_dex_emit_method(Buf *out, const DexMethodView *v)
{
    buf_ch(out, '{');
    int xf = 1;
    buf_dec_field(out, "index", v->index, &xf);
    buf_str_field(out, "class", v->class_desc.data ? v->class_desc.data
                  : (const uint8_t *)"", v->class_desc.len, &xf);
    buf_str_field(out, "name", v->name.data ? v->name.data : (const uint8_t *)"",
                  v->name.len, &xf);
    buf_str_field(out, "proto", v->proto.data ? v->proto.data : (const uint8_t *)"",
                  v->proto.len, &xf);
    buf_str_field(out, "qualified", v->qualified.data ? v->qualified.data
                  : (const uint8_t *)"", v->qualified.len, &xf);
    buf_hex_field(out, "access_flags", v->access, &xf);
    buf_bool_field(out, "has_code", v->has_code, &xf);
    if (v->code_invalid) buf_bool_field(out, "code_invalid", 1, &xf);
    if (v->code_off) buf_hex_field(out, "code_offset", v->code_off, &xf);
    if (v->has_code) {
        buf_hex_field(out, "code_size", (uint64_t)v->insns_size * 2, &xf);
        buf_dec_field(out, "registers", v->registers_size, &xf);
        buf_dec_field(out, "ins_size", v->ins_size, &xf);
        buf_dec_field(out, "outs_size", v->outs_size, &xf);
        buf_dec_field(out, "tries_size", v->tries_size, &xf);
    }
    buf_ch(out, '}');
}

typedef struct {
    Buf *out;
    uint64_t cursor, limit;
    const uint8_t *filter;
    size_t filter_len;
    uint64_t emitted, next_cursor;
    int more;
} DexListCtx;

static int bc_dex_list_visit(void *vctx, const DexMethodView *v)
{
    DexListCtx *c = vctx;
    if (v->index < c->cursor) return 0;
    if (c->filter_len
        && !bc_filter_match(v->qualified.data, v->qualified.len, c->filter, c->filter_len)
        && !bc_filter_match(v->name.data, v->name.len, c->filter, c->filter_len))
        return 0;
    if (c->emitted >= c->limit) {
        c->more = 1;
        c->next_cursor = v->index;
        return 1;
    }
    if (c->emitted) buf_ch(c->out, ',');
    bc_dex_emit_method(c->out, v);
    c->emitted++;
    return 0;
}

static int bc_dex_list(Buf *out, const uint8_t *map, size_t sz, uint64_t cursor,
                       uint64_t limit, const uint8_t *filter, size_t filter_len)
{
    DexInfo x;
    if (!dex_open(map, sz, &x)) return AN_ERR_FORMAT;
    if (limit == 0) limit = 64;
    if (limit > 512) limit = 512;
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_hex_field(out, "size", sz, &f);
    dex_emit_header_fields(out, &x, &f);
    buf_key(out, "items", &f);
    buf_ch(out, '[');
    DexListCtx c;
    memset(&c, 0, sizeof c);
    c.out = out; c.cursor = cursor; c.limit = limit;
    c.filter = filter; c.filter_len = filter_len;
    int trunc = 0;
    bc_dex_foreach_method(&x, bc_dex_list_visit, &c, &trunc);
    buf_ch(out, ']');
    buf_dec_field(out, "methods_offset", cursor, &f);
    buf_dec_field(out, "methods_emitted", c.emitted, &f);
    buf_bool_field(out, "methods_truncated", trunc || c.more, &f);
    if (c.more) buf_dec_field(out, "next_cursor", c.next_cursor, &f);
    buf_key(out, "stop_reason", &f);
    buf_json_cstr(out, c.more ? "page_limit" : "end", c.more ? 10 : 3);
    buf_ch(out, '}');
    return AN_OK;
}

typedef struct {
    uint64_t want;
    const uint8_t *sel;
    size_t sel_len;
    uint64_t have_exact, exact_idx, sub_idx;
    int have_sub;
} DexFindCtx;

static int bc_dex_find_visit(void *ctx, const DexMethodView *v)
{
    DexFindCtx *c = ctx;
    int exact = (v->qualified.len == c->sel_len && v->qualified.len
                 && memcmp(v->qualified.data, c->sel, c->sel_len) == 0)
             || (v->name.len == c->sel_len && v->name.len
                 && memcmp(v->name.data, c->sel, c->sel_len) == 0);
    if (exact) { c->have_exact = 1; c->exact_idx = v->index; return 1; }
    if (!c->have_sub && (bc_filter_match(v->qualified.data, v->qualified.len, c->sel, c->sel_len)
                         || bc_filter_match(v->name.data, v->name.len, c->sel, c->sel_len))) {
        c->have_sub = 1;
        c->sub_idx = v->index;
    }
    return 0;
}

typedef struct {
    uint64_t want;
    int got;
    Buf class_desc, name, proto, qualified;
    DexMethodView view;
} DexCopyCtx;

static int bc_dex_copy_visit(void *ctx, const DexMethodView *v)
{
    DexCopyCtx *c = ctx;
    if (v->index != c->want) return 0;
    c->view = *v;
    buf_put(&c->class_desc, v->class_desc.data ? v->class_desc.data : (const uint8_t *)"",
            v->class_desc.len);
    buf_put(&c->name, v->name.data ? v->name.data : (const uint8_t *)"", v->name.len);
    buf_put(&c->proto, v->proto.data ? v->proto.data : (const uint8_t *)"", v->proto.len);
    buf_put(&c->qualified, v->qualified.data ? v->qualified.data : (const uint8_t *)"",
            v->qualified.len);
    c->view.class_desc = c->class_desc;
    c->view.name = c->name;
    c->view.proto = c->proto;
    c->view.qualified = c->qualified;
    c->got = 1;
    return 1;
}

static int bc_dex_detail(Buf *out, const uint8_t *map, size_t sz, uint64_t cursor,
                         uint64_t limit, uint64_t line_limit,
                         const uint8_t *selector, size_t selector_len)
{
    DexInfo x;
    if (!dex_open(map, sz, &x)) return AN_ERR_FORMAT;
    uint64_t want = 0, idx = 0;
    if (bc_selector_index(selector, selector_len, &idx)) want = idx;
    else {
        DexFindCtx fc;
        memset(&fc, 0, sizeof fc);
        fc.sel = selector; fc.sel_len = selector_len;
        bc_dex_foreach_method(&x, bc_dex_find_visit, &fc, NULL);
        if (fc.have_exact) want = fc.exact_idx;
        else if (fc.have_sub) want = fc.sub_idx;
        else return AN_ERR_NOT_FOUND;
    }
    DexCopyCtx cc;
    memset(&cc, 0, sizeof cc);
    cc.want = want;
    bc_dex_foreach_method(&x, bc_dex_copy_visit, &cc, NULL);
    if (!cc.got) {
        free(cc.class_desc.data); free(cc.name.data);
        free(cc.proto.data); free(cc.qualified.data);
        return AN_ERR_NOT_FOUND;
    }
    const DexMethodView *mv = &cc.view;
    if (!mv->has_code) {
        buf_ch(out, '{');
        int f = 1;
        buf_dec_field(out, "schema_version", 1, &f);
        buf_hex_field(out, "size", sz, &f);
        buf_key(out, "format", &f);
        buf_json_cstr(out, "DEX", 3);
        buf_key(out, "version", &f);
        buf_json_cstr(out, x.version, 3);
        buf_key(out, "method", &f);
        bc_dex_emit_method(out, mv);
        buf_bool_field(out, "has_code", 0, &f);
        if (mv->code_invalid) buf_bool_field(out, "code_invalid", 1, &f);
        buf_dec_field(out, "instructions_total", 0, &f);
        buf_dec_field(out, "instructions_emitted", 0, &f);
        buf_key(out, "instructions", &f); buf_lit(out, "[]");
        buf_dec_field(out, "blocks_total", 0, &f);
        buf_key(out, "blocks", &f); buf_lit(out, "[]");
        buf_key(out, "lines", &f); buf_lit(out, "[]");
        buf_dec_field(out, "lines_emitted", 0, &f);
        buf_key(out, "stop_reason", &f);
        const char *sr = mv->code_invalid ? "invalid_code" : "no_code";
        buf_json_cstr(out, sr, strlen(sr));
        buf_ch(out, '}');
        free(cc.class_desc.data); free(cc.name.data);
        free(cc.proto.data); free(cc.qualified.data);
        return AN_OK;
    }
    if (cursor > BC_MAX_INSNS) {
        free(cc.class_desc.data); free(cc.name.data);
        free(cc.proto.data); free(cc.qualified.data);
        return AN_ERR_CURSOR;
    }
    BcCode bc;
    if (!bc_dex_decode(&x, mv, &bc)) {
        bc_code_free(&bc);
        free(cc.class_desc.data); free(cc.name.data);
        free(cc.proto.data); free(cc.qualified.data);
        return AN_ERR_FORMAT;
    }
    BcCfg cfg;
    if (!bc_cfg_build(&bc, &cfg)) {
        bc_code_free(&bc);
        free(cc.class_desc.data); free(cc.name.data);
        free(cc.proto.data); free(cc.qualified.data);
        return AN_ERR_OOM;
    }
    if (cursor > bc.nins) {
        bc_cfg_free(&cfg); bc_code_free(&bc);
        free(cc.class_desc.data); free(cc.name.data);
        free(cc.proto.data); free(cc.qualified.data);
        return AN_ERR_CURSOR;
    }
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_hex_field(out, "size", sz, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, "DEX", 3);
    buf_key(out, "version", &f);
    buf_json_cstr(out, x.version, 3);
    buf_key(out, "method", &f);
    bc_dex_emit_method(out, mv);
    bc_emit_insn_page(out, &f, &bc, cursor, limit, bc_dex_format, &x);
    bc_emit_blocks(out, &f, &bc, &cfg);
    bc_emit_handlers(out, &f, &bc);
    bc_emit_pseudocode(out, &f, &bc, &cfg, line_limit, bc_dex_pseudo, &x);
    if (bc.decode_errors) buf_dec_field(out, "decode_errors", bc.decode_errors, &f);
    if (bc.truncated) buf_bool_field(out, "truncated", 1, &f);
    buf_key(out, "stop_reason", &f);
    const char *sr = bc.stop_reason ? bc.stop_reason : "complete";
    buf_json_cstr(out, sr, strlen(sr));
    buf_ch(out, '}');
    bc_cfg_free(&cfg);
    bc_code_free(&bc);
    free(cc.class_desc.data); free(cc.name.data);
    free(cc.proto.data); free(cc.qualified.data);
    return AN_OK;
}
