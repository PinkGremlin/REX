/* CIL (.NET IL) method decoding on top of the CLR metadata reader.
   Bounded instruction decode, CFG blocks, exception regions and heuristic
   stack-expression pseudocode. Uses the standard ECMA-335 opcode table. */

enum {
    IL_OP_NONE = 0, IL_OP_BR8, IL_OP_BR32, IL_OP_I8, IL_OP_I32, IL_OP_I64,
    IL_OP_R4, IL_OP_R8, IL_OP_VAR8, IL_OP_VAR16, IL_OP_ARG8, IL_OP_ARG16,
    IL_OP_STR, IL_OP_METHOD, IL_OP_FIELD, IL_OP_TYPE, IL_OP_TOK, IL_OP_SIG,
    IL_OP_SWITCH
};

enum {
    IL_FLOW_NEXT = 0, IL_FLOW_BRANCH, IL_FLOW_COND, IL_FLOW_CALL,
    IL_FLOW_RETURN, IL_FLOW_THROW, IL_FLOW_META, IL_FLOW_BREAK
};

/* Generated from the ECMA-335 IL opcode table (Mono.Cecil OpCodes metadata). */
typedef struct { const char *name; uint8_t operand; uint8_t flow; } IlOp;
static const IlOp il_ops1[256] = {
    [0x00] = { "nop", IL_OP_NONE, IL_FLOW_NEXT },
    [0x01] = { "break", IL_OP_NONE, IL_FLOW_BREAK },
    [0x02] = { "ldarg.0", IL_OP_NONE, IL_FLOW_NEXT },
    [0x03] = { "ldarg.1", IL_OP_NONE, IL_FLOW_NEXT },
    [0x04] = { "ldarg.2", IL_OP_NONE, IL_FLOW_NEXT },
    [0x05] = { "ldarg.3", IL_OP_NONE, IL_FLOW_NEXT },
    [0x06] = { "ldloc.0", IL_OP_NONE, IL_FLOW_NEXT },
    [0x07] = { "ldloc.1", IL_OP_NONE, IL_FLOW_NEXT },
    [0x08] = { "ldloc.2", IL_OP_NONE, IL_FLOW_NEXT },
    [0x09] = { "ldloc.3", IL_OP_NONE, IL_FLOW_NEXT },
    [0x0a] = { "stloc.0", IL_OP_NONE, IL_FLOW_NEXT },
    [0x0b] = { "stloc.1", IL_OP_NONE, IL_FLOW_NEXT },
    [0x0c] = { "stloc.2", IL_OP_NONE, IL_FLOW_NEXT },
    [0x0d] = { "stloc.3", IL_OP_NONE, IL_FLOW_NEXT },
    [0x0e] = { "ldarg.s", IL_OP_ARG8, IL_FLOW_NEXT },
    [0x0f] = { "ldarga.s", IL_OP_ARG8, IL_FLOW_NEXT },
    [0x10] = { "starg.s", IL_OP_ARG8, IL_FLOW_NEXT },
    [0x11] = { "ldloc.s", IL_OP_VAR8, IL_FLOW_NEXT },
    [0x12] = { "ldloca.s", IL_OP_VAR8, IL_FLOW_NEXT },
    [0x13] = { "stloc.s", IL_OP_VAR8, IL_FLOW_NEXT },
    [0x14] = { "ldnull", IL_OP_NONE, IL_FLOW_NEXT },
    [0x15] = { "ldc.i4.m1", IL_OP_NONE, IL_FLOW_NEXT },
    [0x16] = { "ldc.i4.0", IL_OP_NONE, IL_FLOW_NEXT },
    [0x17] = { "ldc.i4.1", IL_OP_NONE, IL_FLOW_NEXT },
    [0x18] = { "ldc.i4.2", IL_OP_NONE, IL_FLOW_NEXT },
    [0x19] = { "ldc.i4.3", IL_OP_NONE, IL_FLOW_NEXT },
    [0x1a] = { "ldc.i4.4", IL_OP_NONE, IL_FLOW_NEXT },
    [0x1b] = { "ldc.i4.5", IL_OP_NONE, IL_FLOW_NEXT },
    [0x1c] = { "ldc.i4.6", IL_OP_NONE, IL_FLOW_NEXT },
    [0x1d] = { "ldc.i4.7", IL_OP_NONE, IL_FLOW_NEXT },
    [0x1e] = { "ldc.i4.8", IL_OP_NONE, IL_FLOW_NEXT },
    [0x1f] = { "ldc.i4.s", IL_OP_I8, IL_FLOW_NEXT },
    [0x20] = { "ldc.i4", IL_OP_I32, IL_FLOW_NEXT },
    [0x21] = { "ldc.i8", IL_OP_I64, IL_FLOW_NEXT },
    [0x22] = { "ldc.r4", IL_OP_R4, IL_FLOW_NEXT },
    [0x23] = { "ldc.r8", IL_OP_R8, IL_FLOW_NEXT },
    [0x25] = { "dup", IL_OP_NONE, IL_FLOW_NEXT },
    [0x26] = { "pop", IL_OP_NONE, IL_FLOW_NEXT },
    [0x27] = { "jmp", IL_OP_METHOD, IL_FLOW_CALL },
    [0x28] = { "call", IL_OP_METHOD, IL_FLOW_CALL },
    [0x29] = { "calli", IL_OP_SIG, IL_FLOW_CALL },
    [0x2a] = { "ret", IL_OP_NONE, IL_FLOW_RETURN },
    [0x2b] = { "br.s", IL_OP_BR8, IL_FLOW_BRANCH },
    [0x2c] = { "brfalse.s", IL_OP_BR8, IL_FLOW_COND },
    [0x2d] = { "brtrue.s", IL_OP_BR8, IL_FLOW_COND },
    [0x2e] = { "beq.s", IL_OP_BR8, IL_FLOW_COND },
    [0x2f] = { "bge.s", IL_OP_BR8, IL_FLOW_COND },
    [0x30] = { "bgt.s", IL_OP_BR8, IL_FLOW_COND },
    [0x31] = { "ble.s", IL_OP_BR8, IL_FLOW_COND },
    [0x32] = { "blt.s", IL_OP_BR8, IL_FLOW_COND },
    [0x33] = { "bne.un.s", IL_OP_BR8, IL_FLOW_COND },
    [0x34] = { "bge.un.s", IL_OP_BR8, IL_FLOW_COND },
    [0x35] = { "bgt.un.s", IL_OP_BR8, IL_FLOW_COND },
    [0x36] = { "ble.un.s", IL_OP_BR8, IL_FLOW_COND },
    [0x37] = { "blt.un.s", IL_OP_BR8, IL_FLOW_COND },
    [0x38] = { "br", IL_OP_BR32, IL_FLOW_BRANCH },
    [0x39] = { "brfalse", IL_OP_BR32, IL_FLOW_COND },
    [0x3a] = { "brtrue", IL_OP_BR32, IL_FLOW_COND },
    [0x3b] = { "beq", IL_OP_BR32, IL_FLOW_COND },
    [0x3c] = { "bge", IL_OP_BR32, IL_FLOW_COND },
    [0x3d] = { "bgt", IL_OP_BR32, IL_FLOW_COND },
    [0x3e] = { "ble", IL_OP_BR32, IL_FLOW_COND },
    [0x3f] = { "blt", IL_OP_BR32, IL_FLOW_COND },
    [0x40] = { "bne.un", IL_OP_BR32, IL_FLOW_COND },
    [0x41] = { "bge.un", IL_OP_BR32, IL_FLOW_COND },
    [0x42] = { "bgt.un", IL_OP_BR32, IL_FLOW_COND },
    [0x43] = { "ble.un", IL_OP_BR32, IL_FLOW_COND },
    [0x44] = { "blt.un", IL_OP_BR32, IL_FLOW_COND },
    [0x45] = { "switch", IL_OP_SWITCH, IL_FLOW_COND },
    [0x46] = { "ldind.i1", IL_OP_NONE, IL_FLOW_NEXT },
    [0x47] = { "ldind.u1", IL_OP_NONE, IL_FLOW_NEXT },
    [0x48] = { "ldind.i2", IL_OP_NONE, IL_FLOW_NEXT },
    [0x49] = { "ldind.u2", IL_OP_NONE, IL_FLOW_NEXT },
    [0x4a] = { "ldind.i4", IL_OP_NONE, IL_FLOW_NEXT },
    [0x4b] = { "ldind.u4", IL_OP_NONE, IL_FLOW_NEXT },
    [0x4c] = { "ldind.i8", IL_OP_NONE, IL_FLOW_NEXT },
    [0x4d] = { "ldind.i", IL_OP_NONE, IL_FLOW_NEXT },
    [0x4e] = { "ldind.r4", IL_OP_NONE, IL_FLOW_NEXT },
    [0x4f] = { "ldind.r8", IL_OP_NONE, IL_FLOW_NEXT },
    [0x50] = { "ldind.ref", IL_OP_NONE, IL_FLOW_NEXT },
    [0x51] = { "stind.ref", IL_OP_NONE, IL_FLOW_NEXT },
    [0x52] = { "stind.i1", IL_OP_NONE, IL_FLOW_NEXT },
    [0x53] = { "stind.i2", IL_OP_NONE, IL_FLOW_NEXT },
    [0x54] = { "stind.i4", IL_OP_NONE, IL_FLOW_NEXT },
    [0x55] = { "stind.i8", IL_OP_NONE, IL_FLOW_NEXT },
    [0x56] = { "stind.r4", IL_OP_NONE, IL_FLOW_NEXT },
    [0x57] = { "stind.r8", IL_OP_NONE, IL_FLOW_NEXT },
    [0x58] = { "add", IL_OP_NONE, IL_FLOW_NEXT },
    [0x59] = { "sub", IL_OP_NONE, IL_FLOW_NEXT },
    [0x5a] = { "mul", IL_OP_NONE, IL_FLOW_NEXT },
    [0x5b] = { "div", IL_OP_NONE, IL_FLOW_NEXT },
    [0x5c] = { "div.un", IL_OP_NONE, IL_FLOW_NEXT },
    [0x5d] = { "rem", IL_OP_NONE, IL_FLOW_NEXT },
    [0x5e] = { "rem.un", IL_OP_NONE, IL_FLOW_NEXT },
    [0x5f] = { "and", IL_OP_NONE, IL_FLOW_NEXT },
    [0x60] = { "or", IL_OP_NONE, IL_FLOW_NEXT },
    [0x61] = { "xor", IL_OP_NONE, IL_FLOW_NEXT },
    [0x62] = { "shl", IL_OP_NONE, IL_FLOW_NEXT },
    [0x63] = { "shr", IL_OP_NONE, IL_FLOW_NEXT },
    [0x64] = { "shr.un", IL_OP_NONE, IL_FLOW_NEXT },
    [0x65] = { "neg", IL_OP_NONE, IL_FLOW_NEXT },
    [0x66] = { "not", IL_OP_NONE, IL_FLOW_NEXT },
    [0x67] = { "conv.i1", IL_OP_NONE, IL_FLOW_NEXT },
    [0x68] = { "conv.i2", IL_OP_NONE, IL_FLOW_NEXT },
    [0x69] = { "conv.i4", IL_OP_NONE, IL_FLOW_NEXT },
    [0x6a] = { "conv.i8", IL_OP_NONE, IL_FLOW_NEXT },
    [0x6b] = { "conv.r4", IL_OP_NONE, IL_FLOW_NEXT },
    [0x6c] = { "conv.r8", IL_OP_NONE, IL_FLOW_NEXT },
    [0x6d] = { "conv.u4", IL_OP_NONE, IL_FLOW_NEXT },
    [0x6e] = { "conv.u8", IL_OP_NONE, IL_FLOW_NEXT },
    [0x6f] = { "callvirt", IL_OP_METHOD, IL_FLOW_CALL },
    [0x70] = { "cpobj", IL_OP_TYPE, IL_FLOW_NEXT },
    [0x71] = { "ldobj", IL_OP_TYPE, IL_FLOW_NEXT },
    [0x72] = { "ldstr", IL_OP_STR, IL_FLOW_NEXT },
    [0x73] = { "newobj", IL_OP_METHOD, IL_FLOW_CALL },
    [0x74] = { "castclass", IL_OP_TYPE, IL_FLOW_NEXT },
    [0x75] = { "isinst", IL_OP_TYPE, IL_FLOW_NEXT },
    [0x76] = { "conv.r.un", IL_OP_NONE, IL_FLOW_NEXT },
    [0x79] = { "unbox", IL_OP_TYPE, IL_FLOW_NEXT },
    [0x7a] = { "throw", IL_OP_NONE, IL_FLOW_THROW },
    [0x7b] = { "ldfld", IL_OP_FIELD, IL_FLOW_NEXT },
    [0x7c] = { "ldflda", IL_OP_FIELD, IL_FLOW_NEXT },
    [0x7d] = { "stfld", IL_OP_FIELD, IL_FLOW_NEXT },
    [0x7e] = { "ldsfld", IL_OP_FIELD, IL_FLOW_NEXT },
    [0x7f] = { "ldsflda", IL_OP_FIELD, IL_FLOW_NEXT },
    [0x80] = { "stsfld", IL_OP_FIELD, IL_FLOW_NEXT },
    [0x81] = { "stobj", IL_OP_TYPE, IL_FLOW_NEXT },
    [0x82] = { "conv.ovf.i1.un", IL_OP_NONE, IL_FLOW_NEXT },
    [0x83] = { "conv.ovf.i2.un", IL_OP_NONE, IL_FLOW_NEXT },
    [0x84] = { "conv.ovf.i4.un", IL_OP_NONE, IL_FLOW_NEXT },
    [0x85] = { "conv.ovf.i8.un", IL_OP_NONE, IL_FLOW_NEXT },
    [0x86] = { "conv.ovf.u1.un", IL_OP_NONE, IL_FLOW_NEXT },
    [0x87] = { "conv.ovf.u2.un", IL_OP_NONE, IL_FLOW_NEXT },
    [0x88] = { "conv.ovf.u4.un", IL_OP_NONE, IL_FLOW_NEXT },
    [0x89] = { "conv.ovf.u8.un", IL_OP_NONE, IL_FLOW_NEXT },
    [0x8a] = { "conv.ovf.i.un", IL_OP_NONE, IL_FLOW_NEXT },
    [0x8b] = { "conv.ovf.u.un", IL_OP_NONE, IL_FLOW_NEXT },
    [0x8c] = { "box", IL_OP_TYPE, IL_FLOW_NEXT },
    [0x8d] = { "newarr", IL_OP_TYPE, IL_FLOW_NEXT },
    [0x8e] = { "ldlen", IL_OP_NONE, IL_FLOW_NEXT },
    [0x8f] = { "ldelema", IL_OP_TYPE, IL_FLOW_NEXT },
    [0x90] = { "ldelem.i1", IL_OP_NONE, IL_FLOW_NEXT },
    [0x91] = { "ldelem.u1", IL_OP_NONE, IL_FLOW_NEXT },
    [0x92] = { "ldelem.i2", IL_OP_NONE, IL_FLOW_NEXT },
    [0x93] = { "ldelem.u2", IL_OP_NONE, IL_FLOW_NEXT },
    [0x94] = { "ldelem.i4", IL_OP_NONE, IL_FLOW_NEXT },
    [0x95] = { "ldelem.u4", IL_OP_NONE, IL_FLOW_NEXT },
    [0x96] = { "ldelem.i8", IL_OP_NONE, IL_FLOW_NEXT },
    [0x97] = { "ldelem.i", IL_OP_NONE, IL_FLOW_NEXT },
    [0x98] = { "ldelem.r4", IL_OP_NONE, IL_FLOW_NEXT },
    [0x99] = { "ldelem.r8", IL_OP_NONE, IL_FLOW_NEXT },
    [0x9a] = { "ldelem.ref", IL_OP_NONE, IL_FLOW_NEXT },
    [0x9b] = { "stelem.i", IL_OP_NONE, IL_FLOW_NEXT },
    [0x9c] = { "stelem.i1", IL_OP_NONE, IL_FLOW_NEXT },
    [0x9d] = { "stelem.i2", IL_OP_NONE, IL_FLOW_NEXT },
    [0x9e] = { "stelem.i4", IL_OP_NONE, IL_FLOW_NEXT },
    [0x9f] = { "stelem.i8", IL_OP_NONE, IL_FLOW_NEXT },
    [0xa0] = { "stelem.r4", IL_OP_NONE, IL_FLOW_NEXT },
    [0xa1] = { "stelem.r8", IL_OP_NONE, IL_FLOW_NEXT },
    [0xa2] = { "stelem.ref", IL_OP_NONE, IL_FLOW_NEXT },
    [0xa3] = { "ldelem.any", IL_OP_TYPE, IL_FLOW_NEXT },
    [0xa4] = { "stelem.any", IL_OP_TYPE, IL_FLOW_NEXT },
    [0xa5] = { "unbox.any", IL_OP_TYPE, IL_FLOW_NEXT },
    [0xb3] = { "conv.ovf.i1", IL_OP_NONE, IL_FLOW_NEXT },
    [0xb4] = { "conv.ovf.u1", IL_OP_NONE, IL_FLOW_NEXT },
    [0xb5] = { "conv.ovf.i2", IL_OP_NONE, IL_FLOW_NEXT },
    [0xb6] = { "conv.ovf.u2", IL_OP_NONE, IL_FLOW_NEXT },
    [0xb7] = { "conv.ovf.i4", IL_OP_NONE, IL_FLOW_NEXT },
    [0xb8] = { "conv.ovf.u4", IL_OP_NONE, IL_FLOW_NEXT },
    [0xb9] = { "conv.ovf.i8", IL_OP_NONE, IL_FLOW_NEXT },
    [0xba] = { "conv.ovf.u8", IL_OP_NONE, IL_FLOW_NEXT },
    [0xc2] = { "refanyval", IL_OP_TYPE, IL_FLOW_NEXT },
    [0xc3] = { "ckfinite", IL_OP_NONE, IL_FLOW_NEXT },
    [0xc6] = { "mkrefany", IL_OP_TYPE, IL_FLOW_NEXT },
    [0xd0] = { "ldtoken", IL_OP_TOK, IL_FLOW_NEXT },
    [0xd1] = { "conv.u2", IL_OP_NONE, IL_FLOW_NEXT },
    [0xd2] = { "conv.u1", IL_OP_NONE, IL_FLOW_NEXT },
    [0xd3] = { "conv.i", IL_OP_NONE, IL_FLOW_NEXT },
    [0xd4] = { "conv.ovf.i", IL_OP_NONE, IL_FLOW_NEXT },
    [0xd5] = { "conv.ovf.u", IL_OP_NONE, IL_FLOW_NEXT },
    [0xd6] = { "add.ovf", IL_OP_NONE, IL_FLOW_NEXT },
    [0xd7] = { "add.ovf.un", IL_OP_NONE, IL_FLOW_NEXT },
    [0xd8] = { "mul.ovf", IL_OP_NONE, IL_FLOW_NEXT },
    [0xd9] = { "mul.ovf.un", IL_OP_NONE, IL_FLOW_NEXT },
    [0xda] = { "sub.ovf", IL_OP_NONE, IL_FLOW_NEXT },
    [0xdb] = { "sub.ovf.un", IL_OP_NONE, IL_FLOW_NEXT },
    [0xdc] = { "endfinally", IL_OP_NONE, IL_FLOW_RETURN },
    [0xdd] = { "leave", IL_OP_BR32, IL_FLOW_BRANCH },
    [0xde] = { "leave.s", IL_OP_BR8, IL_FLOW_BRANCH },
    [0xdf] = { "stind.i", IL_OP_NONE, IL_FLOW_NEXT },
    [0xe0] = { "conv.u", IL_OP_NONE, IL_FLOW_NEXT },
};
static const IlOp il_ops2[32] = {
    [0x00] = { "arglist", IL_OP_NONE, IL_FLOW_NEXT },
    [0x01] = { "ceq", IL_OP_NONE, IL_FLOW_NEXT },
    [0x02] = { "cgt", IL_OP_NONE, IL_FLOW_NEXT },
    [0x03] = { "cgt.un", IL_OP_NONE, IL_FLOW_NEXT },
    [0x04] = { "clt", IL_OP_NONE, IL_FLOW_NEXT },
    [0x05] = { "clt.un", IL_OP_NONE, IL_FLOW_NEXT },
    [0x06] = { "ldftn", IL_OP_METHOD, IL_FLOW_NEXT },
    [0x07] = { "ldvirtftn", IL_OP_METHOD, IL_FLOW_NEXT },
    [0x09] = { "ldarg", IL_OP_ARG16, IL_FLOW_NEXT },
    [0x0a] = { "ldarga", IL_OP_ARG16, IL_FLOW_NEXT },
    [0x0b] = { "starg", IL_OP_ARG16, IL_FLOW_NEXT },
    [0x0c] = { "ldloc", IL_OP_VAR16, IL_FLOW_NEXT },
    [0x0d] = { "ldloca", IL_OP_VAR16, IL_FLOW_NEXT },
    [0x0e] = { "stloc", IL_OP_VAR16, IL_FLOW_NEXT },
    [0x0f] = { "localloc", IL_OP_NONE, IL_FLOW_NEXT },
    [0x11] = { "endfilter", IL_OP_NONE, IL_FLOW_RETURN },
    [0x12] = { "unaligned.", IL_OP_I8, IL_FLOW_META },
    [0x13] = { "volatile.", IL_OP_NONE, IL_FLOW_META },
    [0x14] = { "tail.", IL_OP_NONE, IL_FLOW_META },
    [0x15] = { "initobj", IL_OP_TYPE, IL_FLOW_NEXT },
    [0x16] = { "constrained.", IL_OP_TYPE, IL_FLOW_NEXT },
    [0x17] = { "cpblk", IL_OP_NONE, IL_FLOW_NEXT },
    [0x18] = { "initblk", IL_OP_NONE, IL_FLOW_NEXT },
    [0x19] = { "no.", IL_OP_I8, IL_FLOW_NEXT },
    [0x1a] = { "rethrow", IL_OP_NONE, IL_FLOW_THROW },
    [0x1c] = { "sizeof", IL_OP_TYPE, IL_FLOW_NEXT },
    [0x1d] = { "refanytype", IL_OP_NONE, IL_FLOW_NEXT },
    [0x1e] = { "readonly.", IL_OP_NONE, IL_FLOW_NEXT },
};


static const IlOp *il_lookup_op(uint32_t op)
{
    if (op <= 0xff)
        return il_ops1[op].name ? &il_ops1[op] : NULL;
    if ((op >> 8) == 0xfe && (op & 0xff) < 32)
        return il_ops2[op & 0xff].name ? &il_ops2[op & 0xff] : NULL;
    return NULL;
}

static void bc_clr_label(Buf *b, int32_t off)
{
    char tmp[24];
    if (off < 0) { buf_lit(b, "IL_????"); return; }
    snprintf(tmp, sizeof tmp, "IL_%04x", (unsigned)off);
    buf_lit(b, tmp);
}

static void bc_clr_parse_eh(const ClrMeta *c, const ClrBody *body, BcCode *bc)
{
    if (!c || !body || !body->fat || !(body->flags & 8))
        return;
    if (body->body_off >= c->pe.sz) return;
    size_t avail = (size_t)body->body_avail;
    if (avail > c->pe.sz - body->body_off)
        avail = (size_t)(c->pe.sz - body->body_off);
    const uint8_t *base = c->pe.map + body->body_off;
    uint64_t p64 = ((uint64_t)body->header_size + body->code_size + 3) & ~(uint64_t)3;
    if (p64 + 4 > avail) return;
    size_t p = (size_t)p64;
    for (int sec = 0; sec < 8 && p + 4 <= avail; ++sec) {
        uint8_t kind = base[p];
        if (!kind) break;
        int fat = (kind & 0x40) != 0;
        int more = (kind & 0x80) != 0;
        int stype = kind & 0x3f;
        size_t dsize = fat ? ((size_t)base[p + 1] | ((size_t)base[p + 2] << 8)
                              | ((size_t)base[p + 3] << 16))
                           : (size_t)base[p + 1];
        if (dsize < 4 || dsize > avail - p) break;
        size_t end = p + dsize;
        size_t q = p + 4;
        if (stype == 1) {
            size_t csz = fat ? 24 : 12;
            while (q + csz <= end) {
                uint32_t flags, try_off, try_len, h_off, h_len, ctype;
                if (fat) {
                    flags = rex_rd32(base + q);
                    try_off = rex_rd32(base + q + 4);
                    try_len = rex_rd32(base + q + 8);
                    h_off = rex_rd32(base + q + 12);
                    h_len = rex_rd32(base + q + 16);
                    ctype = rex_rd32(base + q + 20);
                } else {
                    flags = rex_rd16(base + q);
                    try_off = rex_rd16(base + q + 2);
                    try_len = base[q + 4];
                    h_off = rex_rd16(base + q + 5);
                    h_len = base[q + 7];
                    ctype = rex_rd32(base + q + 8);
                }
                q += csz;
                int catch_all = flags == 2 || flags == 4 || (flags == 0 && ctype == 0);
                if (!bc_add_handler(bc, try_off, try_off + try_len, h_off,
                                    -1, catch_all))
                    break;
                if (flags == 0 && ctype && bc->nh)
                    bc->handlers[bc->nh - 1].catch_token = ctype;
                (void)h_len;
            }
        }
        if (!more) break;
        p = (end + 3) & ~(size_t)3;
    }
}

static void bc_clr_decode(const ClrMeta *c, const ClrBody *body, BcCode *bc)
{
    memset(bc, 0, sizeof *bc);
    bc->clr = c;
    bc->code = c->pe.map + body->code_off;
    bc->code_len = body->code_size;
    bc->max_stack = body->max_stack;
    bc->truncated = body->truncated;
    size_t pos = 0;
    while (pos < bc->code_len) {
        size_t start = pos;
        uint8_t b0 = bc->code[pos++];
        uint32_t op = b0;
        const IlOp *oi = NULL;
        if (b0 == 0xfe) {
            if (pos >= bc->code_len) {
                bc->decode_errors++;
                bc->stop_reason = "truncated_instruction";
                break;
            }
            uint8_t b1 = bc->code[pos++];
            op = 0xfe00u | b1;
            oi = il_lookup_op(op);
        } else {
            oi = il_lookup_op(op);
        }
        if (!oi) {
            bc->decode_errors++;
            bc->unsupported++;
            bc->stop_reason = "invalid_opcode";
            break;
        }
        BcInsn *in = bc_add_insn(bc);
        if (!in) break;
        in->off = (uint32_t)start;
        in->op = op;
        in->flow = BC_FLOW_NORMAL;
        in->target = -1;
        int64_t imm = 0;
        uint32_t a = 0;
        int bad = 0;
        switch (oi->operand) {
        case IL_OP_NONE:
            break;
        case IL_OP_BR8:
            if (pos + 1 > bc->code_len) { bad = 1; break; }
            imm = (int8_t)bc->code[pos];
            pos += 1;
            break;
        case IL_OP_I8:
            if (pos + 1 > bc->code_len) { bad = 1; break; }
            imm = (int8_t)bc->code[pos];
            pos += 1;
            break;
        case IL_OP_VAR8:
        case IL_OP_ARG8:
            if (pos + 1 > bc->code_len) { bad = 1; break; }
            a = bc->code[pos];
            pos += 1;
            break;
        case IL_OP_R4:
            if (pos + 4 > bc->code_len) { bad = 1; break; }
            pos += 4;
            break;
        case IL_OP_BR32:
            if (pos + 4 > bc->code_len) { bad = 1; break; }
            imm = (int32_t)rex_rd32(bc->code + pos);
            pos += 4;
            break;
        case IL_OP_I32:
            if (pos + 4 > bc->code_len) { bad = 1; break; }
            imm = (int32_t)rex_rd32(bc->code + pos);
            pos += 4;
            break;
        case IL_OP_I64:
        case IL_OP_R8:
            if (pos + 8 > bc->code_len) { bad = 1; break; }
            if (oi->operand == IL_OP_I64)
                imm = (int64_t)rex_rd64(bc->code + pos);
            pos += 8;
            break;
        case IL_OP_VAR16:
        case IL_OP_ARG16:
            if (pos + 2 > bc->code_len) { bad = 1; break; }
            a = rex_rd16(bc->code + pos);
            pos += 2;
            break;
        case IL_OP_STR:
        case IL_OP_METHOD:
        case IL_OP_FIELD:
        case IL_OP_TYPE:
        case IL_OP_TOK:
        case IL_OP_SIG:
            if (pos + 4 > bc->code_len) { bad = 1; break; }
            a = rex_rd32(bc->code + pos);
            pos += 4;
            break;
        case IL_OP_SWITCH: {
            if (pos + 4 > bc->code_len) { bad = 1; break; }
            uint32_t count = rex_rd32(bc->code + pos);
            if (count > BC_MAX_SWITCH
                || (uint64_t)pos + 4 + (uint64_t)count * 4 > bc->code_len) {
                bc->truncated = 1;
                bc->decode_errors++;
                bc->stop_reason = "invalid_switch";
                bad = 1;
                break;
            }
            if (bc->nsw + count > BC_MAX_SWITCH) {
                bc->truncated = 1;
                bc->decode_errors++;
                bc->stop_reason = "switch_limit";
                bad = 1;
                break;
            }
            pos += 4;
            uint32_t sw_off = (uint32_t)bc->nsw;
            size_t end_off = pos + (size_t)count * 4;
            for (uint32_t k = 0; k < count; ++k) {
                int32_t rel = (int32_t)rex_rd32(bc->code + pos + k * 4);
                int64_t tgt = (int64_t)end_off + rel;
                if (!bc_add_switch(bc, (int64_t)k,
                                   (int32_t)(tgt < -0x40000000 ? -0x40000000 : tgt))) {
                    bad = 1;
                    break;
                }
            }
            if (bad) break;
            pos = end_off;
            in->size = (uint32_t)(pos - start);
            in->sw_off = sw_off;
            in->sw_n = (uint16_t)count;
            in->target = (int32_t)pos;
            in->flow = BC_FLOW_SWITCH;
            in->imm = 0;
            in->a = 0;
            continue;
        }
        default:
            bad = 1;
            break;
        }
        if (bad) {
            if (bc->nins) bc->nins--;
            if (!bc->stop_reason) bc->stop_reason = "truncated_instruction";
            bc->decode_errors++;
            break;
        }
        in->size = (uint32_t)(pos - start);
        in->imm = imm;
        in->a = a;
        if (oi->operand == IL_OP_BR8 || oi->operand == IL_OP_BR32) {
            int64_t tgt = (int64_t)start + in->size + imm;
            in->target = (int32_t)(tgt < -0x40000000 ? -0x40000000
                                 : tgt > 0x3fffffff ? 0x3fffffff : tgt);
        }
        switch (oi->flow) {
        case IL_FLOW_BRANCH: in->flow = BC_FLOW_GOTO; break;
        case IL_FLOW_COND: in->flow = BC_FLOW_COND; break;
        case IL_FLOW_RETURN: in->flow = BC_FLOW_RETURN; break;
        case IL_FLOW_THROW: in->flow = BC_FLOW_THROW; break;
        default: break;
        }
    }
    bc_clr_parse_eh(c, body, bc);
    if (!bc->stop_reason)
        bc->stop_reason = bc->truncated ? "truncated" : "complete";
}

static void bc_clr_method_owner_name(const ClrMeta *c, uint32_t mrow, Buf *o)
{
    uint32_t owner = clr_method_owner(c, mrow);
    if (owner) clr_append_td_name(c, owner, o);
}

static void bc_clr_method_full(const ClrMeta *c, uint32_t mrow, Buf *o)
{
    Buf own = {0};
    bc_clr_method_owner_name(c, mrow, &own);
    if (own.len) { buf_put(o, own.data, own.len); buf_lit(o, "::"); }
    ClrMethodRow m;
    clr_method_parts(c, mrow, &m);
    const uint8_t *nm = NULL;
    size_t nl = 0;
    clr_get_str(c, m.name_i, &nm, &nl);
    buf_put(o, nm, nl);
    free(own.data);
}

static void bc_clr_emit_method_obj(Buf *out, const ClrMeta *c, uint32_t row)
{
    ClrMethodRow m;
    clr_method_parts(c, row, &m);
    const uint8_t *nm = NULL;
    size_t nl = 0;
    clr_get_str(c, m.name_i, &nm, &nl);
    Buf own = {0}, full = {0}, sig = {0};
    bc_clr_method_owner_name(c, row, &own);
    bc_clr_method_full(c, row, &full);
    const uint8_t *rp = clr_row(c, 6, row);
    if (rp) clr_method_sig(c, rp, &sig);
    char tok[16];
    snprintf(tok, sizeof tok, "0x%08x", 0x06000000u | row);
    const char *ct = (m.impl_flags & 3u) == 0 ? "il"
                   : (m.impl_flags & 3u) == 1 ? "native"
                   : (m.impl_flags & 3u) == 2 ? "optil" : "runtime";
    buf_ch(out, '{');
    int f = 1;
    buf_key(out, "token", &f);
    buf_json_cstr(out, tok, strlen(tok));
    buf_dec_field(out, "row", row, &f);
    buf_str_field(out, "name", nm, nl, &f);
    buf_str_field(out, "declaring_type", own.data ? own.data
                  : (const uint8_t *)"", own.len, &f);
    buf_str_field(out, "full_name", full.data ? full.data
                  : (const uint8_t *)"", full.len, &f);
    buf_str_field(out, "signature", sig.data ? sig.data
                  : (const uint8_t *)"?", sig.data ? sig.len : 1, &f);
    if (m.rva) buf_hex_field(out, "rva", m.rva, &f);
    buf_hex_field(out, "flags_raw", m.flags, &f);
    buf_hex_field(out, "impl_flags_raw", m.impl_flags, &f);
    buf_key(out, "code_type", &f);
    buf_json_cstr(out, ct, strlen(ct));
    buf_bool_field(out, "managed", (m.impl_flags & 4u) == 0, &f);
    ClrBody body;
    int has_code = (m.impl_flags & 3u) == 0 && m.rva
                   && clr_method_body(c, row, &body) && body.valid;
    buf_bool_field(out, "has_code", has_code, &f);
    if (has_code) {
        buf_key(out, "body", &f);
        buf_ch(out, '{');
        int bf = 1;
        buf_key(out, "header", &bf);
        buf_json_cstr(out, body.fat ? "fat" : "tiny", body.fat ? 3 : 4);
        buf_hex_field(out, "code_size", body.code_size, &bf);
        buf_dec_field(out, "max_stack", body.max_stack, &bf);
        if (body.truncated) buf_bool_field(out, "truncated", 1, &bf);
        buf_ch(out, '}');
    }
    buf_ch(out, '}');
    free(own.data); free(full.data); free(sig.data);
}

static int bc_clr_parse_cached(const uint8_t *map, size_t sz, ClrMeta *c)
{
    PeMeta pm;
    if (!pe_parse_meta(map, sz, &pm))
        return 0;
    if (!clr_parse(&pm, c) || !c->tables_ok)
        return 0;
    return 1;
}

static void bc_clr_assembly_name(const ClrMeta *c, const uint8_t **p, size_t *n)
{
    *p = (const uint8_t *)"";
    *n = 0;
    const uint8_t *r = clr_row(c, 32, 1);
    if (!r) return;
    size_t off = 16 + c->sz_blob;
    clr_get_str(c, clr_ri(r + off, c->sz_str), p, n);
}

static int bc_clr_method_matches(const ClrMeta *c, uint32_t row,
                                 const uint8_t *sel, size_t sellen,
                                 int *exact)
{
    *exact = 0;
    ClrMethodRow m;
    clr_method_parts(c, row, &m);
    const uint8_t *nm = NULL;
    size_t nl = 0;
    clr_get_str(c, m.name_i, &nm, &nl);
    Buf full = {0};
    bc_clr_method_full(c, row, &full);
    char tok[16];
    snprintf(tok, sizeof tok, "0x%08x", 0x06000000u | row);
    int hit = 0;
    if (nl == sellen && memcmp(nm, sel, sellen) == 0) { *exact = 1; hit = 1; }
    if (!hit && full.len == sellen && memcmp(full.data, sel, sellen) == 0) {
        *exact = 1;
        hit = 1;
    }
    if (!hit && strlen(tok) == sellen && memcmp(tok, sel, sellen) == 0) {
        *exact = 1;
        hit = 1;
    }
    if (!hit && clr_compare_substr(full.data ? full.data : (const uint8_t *)"",
                                   full.len, sel, sellen))
        hit = 1;
    if (!hit && clr_compare_substr(nm, nl, sel, sellen))
        hit = 1;
    free(full.data);
    return hit;
}

static int bc_clr_list(Buf *out, const uint8_t *map, size_t sz, uint64_t cursor,
                       uint64_t limit, const uint8_t *filter, size_t filter_len)
{
    ClrMeta c;
    if (!bc_clr_parse_cached(map, sz, &c))
        return AN_ERR_FORMAT;
    if (cursor > c.rows[6])
        return AN_ERR_CURSOR;
    if (limit == 0) limit = 64;
    if (limit > 512) limit = 512;
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_hex_field(out, "size", sz, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, "CLR", 3);
    buf_key(out, "runtime_version", &f);
    buf_json_cstr(out, c.version_set ? c.version : "",
                  strlen(c.version_set ? c.version : ""));
    const uint8_t *an = NULL;
    size_t anl = 0;
    bc_clr_assembly_name(&c, &an, &anl);
    if (anl) buf_str_field(out, "assembly", an, anl, &f);
    buf_key(out, "items", &f);
    buf_ch(out, '[');
    uint64_t emitted = 0, next = 0;
    int more = 0;
    for (uint64_t i = cursor; i < c.rows[6]; ++i) {
        uint32_t row = (uint32_t)i + 1;
        if (filter_len) {
            ClrMethodRow m;
            clr_method_parts(&c, row, &m);
            const uint8_t *nm = NULL;
            size_t nl = 0;
            clr_get_str(&c, m.name_i, &nm, &nl);
            Buf full = {0};
            bc_clr_method_full(&c, row, &full);
            int match = clr_compare_substr(full.data ? full.data
                                           : (const uint8_t *)"",
                                           full.len, filter, filter_len)
                     || clr_compare_substr(nm, nl, filter, filter_len);
            free(full.data);
            if (!match) continue;
        }
        if (emitted >= limit) { more = 1; next = i; break; }
        if (emitted) buf_ch(out, ',');
        bc_clr_emit_method_obj(out, &c, row);
        emitted++;
    }
    buf_ch(out, ']');
    buf_dec_field(out, "methods_offset", cursor, &f);
    buf_dec_field(out, "methods_emitted", emitted, &f);
    buf_dec_field(out, "methods_total", c.rows[6], &f);
    if (more) buf_dec_field(out, "next_cursor", next, &f);
    buf_key(out, "stop_reason", &f);
    buf_json_cstr(out, more ? "page_limit" : "end", more ? 10 : 3);
    buf_ch(out, '}');
    return AN_OK;
}

static void bc_clr_format(void *vctx, const BcCode *bc, const BcInsn *in,
                          Buf *mn, Buf *ops)
{
    const ClrMeta *c = vctx;
    const IlOp *oi = il_lookup_op(in->op);
    if (!oi) {
        buf_lit(mn, "unknown");
        return;
    }
    buf_lit(mn, oi->name);
    switch (oi->operand) {
    case IL_OP_NONE:
        break;
    case IL_OP_BR8:
    case IL_OP_BR32:
        bc_clr_label(ops, in->target);
        break;
    case IL_OP_SWITCH:
        buf_lit(ops, "default ");
        bc_clr_label(ops, in->target);
        buf_lit(ops, " (");
        buf_dec(ops, in->sw_n);
        buf_lit(ops, " cases)");
        break;
    case IL_OP_I8:
    case IL_OP_I32:
    case IL_OP_I64:
        buf_i64(ops, in->imm);
        break;
    case IL_OP_R4:
    case IL_OP_R8: {
        size_t opb = in->op > 0xff ? 2 : 1;
        if ((uint64_t)in->off + opb + (oi->operand == IL_OP_R4 ? 4 : 8) <= bc->code_len) {
            const uint8_t *p = bc->code + in->off + opb;
            char tmp[48];
            if (oi->operand == IL_OP_R4) {
                float fv;
                uint32_t u = rex_rd32(p);
                memcpy(&fv, &u, 4);
                snprintf(tmp, sizeof tmp, "%.9g", (double)fv);
            } else {
                double dv;
                uint64_t u = rex_rd64(p);
                memcpy(&dv, &u, 8);
                snprintf(tmp, sizeof tmp, "%.17g", dv);
            }
            buf_lit(ops, tmp);
        }
        break;
    }
    case IL_OP_VAR8:
    case IL_OP_VAR16:
    case IL_OP_ARG8:
    case IL_OP_ARG16:
        buf_dec(ops, in->a);
        break;
    case IL_OP_STR: {
        const uint8_t *p = NULL;
        size_t n = 0;
        if (clr_user_string(c, in->a, &p, &n)) {
            Buf t = {0};
            clr_utf16_to_utf8(p, n / 2, &t);
            bc_put_quoted(ops, t.data ? t.data : (const uint8_t *)"", t.len);
            free(t.data);
        } else {
            char tmp[24];
            snprintf(tmp, sizeof tmp, "0x%08x", in->a);
            buf_lit(ops, tmp);
        }
        break;
    }
    case IL_OP_METHOD:
    case IL_OP_FIELD:
        clr_method_token_name(c, in->a, ops, 1);
        break;
    case IL_OP_TYPE:
    case IL_OP_TOK: {
        uint32_t table = in->a >> 24, row = in->a & 0xffffffu;
        if (table == 0x01 || table == 0x02) {
            clr_type_token_name(c, in->a, ops);
        } else if (table == 0x06 || table == 0x0a || table == 0x2b
                   || table == 0x04) {
            clr_method_token_name(c, in->a, ops, table != 0x04);
        } else if (table == 0x1b && row && row <= c->rows[27]) {
            char tmp[32];
            snprintf(tmp, sizeof tmp, "typespec#%u", row);
            buf_lit(ops, tmp);
        } else {
            char tmp[24];
            snprintf(tmp, sizeof tmp, "0x%08x", in->a);
            buf_lit(ops, tmp);
        }
        break;
    }
    case IL_OP_SIG: {
        char tmp[24];
        snprintf(tmp, sizeof tmp, "sig 0x%08x", in->a);
        buf_lit(ops, tmp);
        break;
    }
    default:
        break;
    }
}

static int bc_clr_token_sig(const ClrMeta *c, uint32_t tok, int *hasthis,
                            uint32_t *pc, int *voidret)
{
    *hasthis = 0; *pc = 0; *voidret = 0;
    if (!tok) return 0;
    uint32_t table = tok >> 24, row = tok & 0xffffffu;
    uint32_t sig = 0;
    if (table == 0x06 && row && row <= c->rows[6]) {
        const uint8_t *r = clr_row(c, 6, row);
        if (!r) return 0;
        size_t p = 8 + c->sz_str;
        sig = clr_ri(r + p, c->sz_blob);
    } else if (table == 0x0a && row && row <= c->rows[10]) {
        const uint8_t *r = clr_row(c, 10, row);
        if (!r) return 0;
        size_t p = c->coded_memberrefparent + c->sz_str;
        sig = clr_ri(r + p, c->sz_blob);
    } else if (table == 0x2b && row && row <= c->rows[43]) {
        const uint8_t *r = clr_row(c, 43, row);
        if (!r) return 0;
        uint32_t mdr = clr_ri(r, c->coded_methoddeforref);
        uint32_t tag = mdr & 1u, idx = mdr >> 1;
        if (tag == 0 && idx && idx <= c->rows[6])
            return bc_clr_token_sig(c, 0x06000000u | idx, hasthis, pc, voidret);
        if (tag == 1 && idx && idx <= c->rows[10])
            return bc_clr_token_sig(c, 0x0a000000u | idx, hasthis, pc, voidret);
        return 0;
    } else {
        return 0;
    }
    const uint8_t *sp = NULL;
    size_t sn = 0;
    if (!clr_get_blob(c, sig, &sp, &sn) || sn < 2) return 0;
    size_t pos = 0;
    uint8_t cc = sp[pos++];
    if (cc & 0x10) {
        uint32_t g = 0;
        if (!clr_cu(sp, sn, &pos, &g)) return 0;
    }
    uint32_t nparams = 0;
    if (!clr_cu(sp, sn, &pos, &nparams)) return 0;
    *hasthis = (cc & 0x20) != 0;
    *pc = nparams;
    if (pos < sn && sp[pos] == 0x01) *voidret = 1;
    return 1;
}

typedef struct {
    Buf e[16];
    int sp;
} BcClrStack;

static void bc_clr_stack_free(BcClrStack *s)
{
    for (int i = 0; i < 16; ++i) free(s->e[i].data);
    memset(s, 0, sizeof *s);
}

static void bc_clr_stack_reset(BcClrStack *s)
{
    s->sp = 0;
    for (int i = 0; i < 16; ++i) buf_reset(&s->e[i]);
}

static void bc_clr_push(BcClrStack *s, const uint8_t *p, size_t n)
{
    if (s->sp >= 16) { s->sp = 0; return; }
    buf_reset(&s->e[s->sp]);
    buf_put(&s->e[s->sp], p ? p : (const uint8_t *)"", n);
    s->sp++;
}

static void bc_clr_push_lit(BcClrStack *s, const char *lit)
{
    bc_clr_push(s, (const uint8_t *)lit, strlen(lit));
}

static void bc_clr_pop(BcClrStack *s, Buf *out)
{
    buf_reset(out);
    if (s->sp <= 0) { buf_lit(out, "?"); return; }
    Buf *b = &s->e[--s->sp];
    buf_put(out, b->data ? b->data : (const uint8_t *)"", b->len);
}

static void bc_clr_binop(BcClrStack *s, const char *op, const char *suffix)
{
    Buf b = {0}, a = {0}, e = {0};
    bc_clr_pop(s, &b);
    bc_clr_pop(s, &a);
    buf_lit(&e, "(");
    buf_put(&e, a.data, a.len);
    buf_lit(&e, op);
    buf_put(&e, b.data, b.len);
    if (suffix) { buf_lit(&e, suffix); }
    buf_lit(&e, ")");
    bc_clr_push(s, e.data, e.len);
    free(a.data); free(b.data); free(e.data);
}

static void bc_clr_unop(BcClrStack *s, const char *op)
{
    Buf a = {0}, e = {0};
    bc_clr_pop(s, &a);
    buf_lit(&e, "("); buf_lit(&e, op);
    buf_put(&e, a.data, a.len);
    buf_ch(&e, ')');
    bc_clr_push(s, e.data, e.len);
    free(a.data); free(e.data);
}

static void bc_clr_pseudo(void *ctx, const BcCode *bc, const BcCfg *cfg,
                          BcLineWriter *lw)
{
    const ClrMeta *c = ctx;
    BcClrStack st;
    memset(&st, 0, sizeof st);
    Buf line = {0}, ops = {0}, a = {0}, b = {0}, e = {0}, mn = {0};
    for (size_t bi = 0; bi < cfg->nblocks && !lw->truncated; ++bi) {
        const BcBlock *blk = &cfg->blocks[bi];
        bc_clr_stack_reset(&st);
        const BcInsn *first = &bc->ins[blk->start];
        if (cfg->labeled && cfg->labeled[bi]) {
            buf_reset(&line);
            bc_append_label(&line, (int32_t)first->off);
            buf_ch(&line, ':');
            bc_lw_line(lw, first->off, line.data, line.len);
            if (lw->truncated) break;
        }
        for (uint32_t ii = blk->start; ii <= blk->end && !lw->truncated; ++ii) {
            const BcInsn *in = &bc->ins[ii];
            uint32_t off = in->off, op = in->op;
            buf_reset(&mn); buf_reset(&ops);
            bc_clr_format(ctx, bc, in, &mn, &ops);
            char nb[64];
            size_t nbl = mn.len < sizeof nb - 1 ? mn.len : sizeof nb - 1;
            if (nbl && mn.data) memcpy(nb, mn.data, nbl);
            nb[nbl] = 0;
            const char *n = nb;
            if (!strcmp(n, "nop") || !strcmp(n, "break")
                || !strcmp(n, "volatile.") || !strcmp(n, "tail.")
                || !strcmp(n, "readonly.") || !strcmp(n, "unaligned.")
                || !strcmp(n, "constrained.") || !strcmp(n, "no."))
                continue;
            if (!strcmp(n, "ldarg.0") || !strcmp(n, "ldarg.1")
                || !strcmp(n, "ldarg.2") || !strcmp(n, "ldarg.3")) {
                char t[16];
                snprintf(t, sizeof t, "arg%u", op - 0x02);
                bc_clr_push(&st, (const uint8_t *)t, strlen(t));
                continue;
            }
            if (!strcmp(n, "ldloc.0") || !strcmp(n, "ldloc.1")
                || !strcmp(n, "ldloc.2") || !strcmp(n, "ldloc.3")) {
                char t[16];
                snprintf(t, sizeof t, "loc%u", op - 0x06);
                bc_clr_push(&st, (const uint8_t *)t, strlen(t));
                continue;
            }
            if (!strcmp(n, "stloc.0") || !strcmp(n, "stloc.1")
                || !strcmp(n, "stloc.2") || !strcmp(n, "stloc.3")) {
                bc_clr_pop(&st, &a);
                buf_reset(&line);
                char t[16];
                snprintf(t, sizeof t, "loc%u", op - 0x0a);
                buf_lit(&line, t); buf_lit(&line, " = ");
                buf_put(&line, a.data, a.len); buf_ch(&line, ';');
                bc_lw_line(lw, off, line.data, line.len);
                continue;
            }
            if (!strcmp(n, "ldc.i4.m1")) {
                bc_clr_push_lit(&st, "-1");
                continue;
            }
            if (op >= 0x16 && op <= 0x1e) {
                char t[16];
                snprintf(t, sizeof t, "%u", op - 0x16);
                bc_clr_push(&st, (const uint8_t *)t, strlen(t));
                continue;
            }
            if (!strcmp(n, "ldstr")) {
                bc_clr_push(&st, ops.data, ops.len);
                continue;
            }
            if (!strcmp(n, "ldnull")) {
                bc_clr_push_lit(&st, "null");
                continue;
            }
            if (!strcmp(n, "ldc.i4.s") || !strcmp(n, "ldc.i4")
                || !strcmp(n, "ldc.i8") || !strcmp(n, "ldc.r4")
                || !strcmp(n, "ldc.r8")) {
                bc_clr_push(&st, ops.data, ops.len);
                continue;
            }
            if (!strcmp(n, "ldarg.s") || !strcmp(n, "ldarg")
                || !strcmp(n, "ldarga.s") || !strcmp(n, "ldarga")) {
                buf_reset(&line);
                if (strstr(n, "arga")) buf_lit(&line, "&");
                buf_lit(&line, "arg");
                buf_dec(&line, in->a);
                bc_clr_push(&st, line.data, line.len);
                continue;
            }
            if (!strcmp(n, "starg.s") || !strcmp(n, "starg")) {
                bc_clr_pop(&st, &a);
                buf_reset(&line);
                buf_lit(&line, "arg"); buf_dec(&line, in->a);
                buf_lit(&line, " = "); buf_put(&line, a.data, a.len);
                buf_ch(&line, ';');
                bc_lw_line(lw, off, line.data, line.len);
                continue;
            }
            if (!strcmp(n, "ldloc.s") || !strcmp(n, "ldloc")
                || !strcmp(n, "ldloca.s") || !strcmp(n, "ldloca")) {
                buf_reset(&line);
                if (strstr(n, "loca")) buf_lit(&line, "&");
                buf_lit(&line, "loc"); buf_dec(&line, in->a);
                bc_clr_push(&st, line.data, line.len);
                continue;
            }
            if (!strcmp(n, "stloc.s") || !strcmp(n, "stloc")) {
                bc_clr_pop(&st, &a);
                buf_reset(&line);
                buf_lit(&line, "loc"); buf_dec(&line, in->a);
                buf_lit(&line, " = "); buf_put(&line, a.data, a.len);
                buf_ch(&line, ';');
                bc_lw_line(lw, off, line.data, line.len);
                continue;
            }
            if (!strcmp(n, "dup")) {
                if (st.sp > 0) {
                    Buf *top = &st.e[st.sp - 1];
                    bc_clr_push(&st, top->data, top->len);
                }
                continue;
            }
            if (!strcmp(n, "pop")) { bc_clr_pop(&st, &a); continue; }
            if (!strcmp(n, "ldsfld") || !strcmp(n, "ldsflda")
                || !strcmp(n, "ldftn") || !strcmp(n, "ldtoken")) {
                bc_clr_push(&st, ops.data, ops.len);
                continue;
            }
            if (!strcmp(n, "ldfld") || !strcmp(n, "ldflda")) {
                bc_clr_pop(&st, &a);
                buf_reset(&e);
                if (!strcmp(n, "ldflda")) buf_lit(&e, "&(");
                buf_put(&e, a.data, a.len); buf_ch(&e, '.');
                buf_put(&e, ops.data, ops.len);
                if (!strcmp(n, "ldflda")) buf_ch(&e, ')');
                bc_clr_push(&st, e.data, e.len);
                continue;
            }
            if (!strcmp(n, "stsfld")) {
                bc_clr_pop(&st, &a);
                buf_reset(&line);
                buf_put(&line, ops.data, ops.len);
                buf_lit(&line, " = "); buf_put(&line, a.data, a.len);
                buf_ch(&line, ';');
                bc_lw_line(lw, off, line.data, line.len);
                continue;
            }
            if (!strcmp(n, "stfld")) {
                bc_clr_pop(&st, &a);
                bc_clr_pop(&st, &b);
                buf_reset(&line);
                buf_put(&line, b.data, b.len); buf_ch(&line, '.');
                buf_put(&line, ops.data, ops.len);
                buf_lit(&line, " = "); buf_put(&line, a.data, a.len);
                buf_ch(&line, ';');
                bc_lw_line(lw, off, line.data, line.len);
                continue;
            }
            if (!strcmp(n, "call") || !strcmp(n, "callvirt")
                || !strcmp(n, "newobj") || !strcmp(n, "jmp")) {
                int hasthis = 0, voidret = 0;
                uint32_t pcount = 0;
                int have_sig = bc_clr_token_sig(c, in->a, &hasthis, &pcount,
                                                &voidret);
                uint32_t pops = have_sig ? pcount : 0;
                if (have_sig && hasthis && strcmp(n, "newobj") != 0)
                    pops++;
                Buf args = {0};
                int firstarg = 1;
                Buf *argv = calloc(pops ? pops : 1, sizeof *argv);
                if (argv) {
                    for (uint32_t k = 0; k < pops; ++k)
                        bc_clr_pop(&st, &argv[pops - 1 - k]);
                    int skip_this = have_sig && hasthis && strcmp(n, "newobj") != 0;
                    for (uint32_t k = skip_this ? 1 : 0; k < pops; ++k) {
                        if (!firstarg) buf_lit(&args, ", ");
                        firstarg = 0;
                        buf_put(&args, argv[k].data ? argv[k].data
                                : (const uint8_t *)"?", argv[k].len);
                    }
                    for (uint32_t k = 0; k < pops; ++k) free(argv[k].data);
                    free(argv);
                }
                if (!strcmp(n, "newobj")) {
                    buf_reset(&e);
                    buf_lit(&e, "new ");
                    buf_put(&e, ops.data, ops.len);
                    buf_ch(&e, '('); buf_put(&e, args.data, args.len);
                    buf_ch(&e, ')');
                    bc_clr_push(&st, e.data, e.len);
                } else {
                    buf_reset(&line);
                    if (!voidret && have_sig) buf_lit(&line, "ret = ");
                    buf_put(&line, ops.data, ops.len);
                    buf_ch(&line, '('); buf_put(&line, args.data, args.len);
                    buf_lit(&line, ");");
                    bc_lw_line(lw, off, line.data, line.len);
                    if (!have_sig || !voidret)
                        bc_clr_push_lit(&st, "ret");
                }
                free(args.data);
                continue;
            }
            if (!strcmp(n, "add") || !strcmp(n, "add.ovf")
                || !strcmp(n, "add.ovf.un")) {
                bc_clr_binop(&st, "+", NULL);
                continue;
            }
            if (!strcmp(n, "sub") || !strcmp(n, "sub.ovf")
                || !strcmp(n, "sub.ovf.un")) {
                bc_clr_binop(&st, "-", NULL);
                continue;
            }
            if (!strcmp(n, "mul") || !strcmp(n, "mul.ovf")
                || !strcmp(n, "mul.ovf.un")) {
                bc_clr_binop(&st, "*", NULL);
                continue;
            }
            if (!strcmp(n, "div")) { bc_clr_binop(&st, "/", NULL); continue; }
            if (!strcmp(n, "div.un")) { bc_clr_binop(&st, "/u", NULL); continue; }
            if (!strcmp(n, "rem")) { bc_clr_binop(&st, "%", NULL); continue; }
            if (!strcmp(n, "rem.un")) { bc_clr_binop(&st, "%u", NULL); continue; }
            if (!strcmp(n, "and")) { bc_clr_binop(&st, " & ", NULL); continue; }
            if (!strcmp(n, "or")) { bc_clr_binop(&st, " | ", NULL); continue; }
            if (!strcmp(n, "xor")) { bc_clr_binop(&st, " ^ ", NULL); continue; }
            if (!strcmp(n, "shl")) { bc_clr_binop(&st, " << ", NULL); continue; }
            if (!strcmp(n, "shr")) { bc_clr_binop(&st, " >> ", NULL); continue; }
            if (!strcmp(n, "shr.un")) { bc_clr_binop(&st, " >>u ", NULL); continue; }
            if (!strcmp(n, "neg")) { bc_clr_unop(&st, "-"); continue; }
            if (!strcmp(n, "not")) { bc_clr_unop(&st, "~"); continue; }
            if (!strncmp(n, "conv.", 5)) {
                bc_clr_pop(&st, &a);
                buf_reset(&e);
                buf_ch(&e, '('); buf_lit(&e, n + 5);
                buf_lit(&e, ")"); buf_put(&e, a.data, a.len);
                bc_clr_push(&st, e.data, e.len);
                continue;
            }
            if (!strcmp(n, "ceq") || !strcmp(n, "cgt")
                || !strcmp(n, "cgt.un") || !strcmp(n, "clt")
                || !strcmp(n, "clt.un")) {
                const char *cmp = !strcmp(n, "ceq") ? " == "
                               : !strcmp(n, "cgt") ? " > "
                               : !strcmp(n, "cgt.un") ? " >u "
                               : !strcmp(n, "clt") ? " < " : " <u ";
                bc_clr_binop(&st, cmp, NULL);
                continue;
            }
            if (!strcmp(n, "br") || !strcmp(n, "br.s")
                || !strcmp(n, "leave") || !strcmp(n, "leave.s")) {
                buf_reset(&line);
                buf_lit(&line, "goto ");
                bc_append_label(&line, in->target);
                buf_ch(&line, ';');
                bc_lw_line(lw, off, line.data, line.len);
                continue;
            }
            if (!strcmp(n, "brtrue") || !strcmp(n, "brtrue.s")
                || !strcmp(n, "brfalse") || !strcmp(n, "brfalse.s")) {
                bc_clr_pop(&st, &a);
                buf_reset(&line);
                if (!strcmp(n, "brtrue") || !strcmp(n, "brtrue.s")) {
                    buf_lit(&line, "if ("); buf_put(&line, a.data, a.len);
                    buf_lit(&line, ") goto ");
                } else {
                    buf_lit(&line, "if (!("); buf_put(&line, a.data, a.len);
                    buf_lit(&line, ")) goto ");
                }
                bc_append_label(&line, in->target);
                buf_ch(&line, ';');
                bc_lw_line(lw, off, line.data, line.len);
                continue;
            }
            if (!strncmp(n, "beq", 3) || !strncmp(n, "bge", 3)
                || !strncmp(n, "bgt", 3) || !strncmp(n, "ble", 3)
                || !strncmp(n, "blt", 3) || !strncmp(n, "bne", 3)) {
                bc_clr_pop(&st, &b);
                bc_clr_pop(&st, &a);
                const char *cmp = " == ";
                if (!strncmp(n, "bne", 3)) cmp = " != ";
                else if (!strncmp(n, "bge", 3)) cmp = " >= ";
                else if (!strncmp(n, "bgt", 3)) cmp = " > ";
                else if (!strncmp(n, "ble", 3)) cmp = " <= ";
                else if (!strncmp(n, "blt", 3)) cmp = " < ";
                buf_reset(&line);
                buf_lit(&line, "if ("); buf_put(&line, a.data, a.len);
                buf_lit(&line, cmp); buf_put(&line, b.data, b.len);
                buf_lit(&line, ") goto ");
                bc_append_label(&line, in->target);
                buf_ch(&line, ';');
                bc_lw_line(lw, off, line.data, line.len);
                continue;
            }
            if (!strcmp(n, "switch")) {
                bc_clr_pop(&st, &a);
                buf_reset(&line);
                buf_lit(&line, "switch ("); buf_put(&line, a.data, a.len);
                buf_lit(&line, ") goto ");
                bc_append_label(&line, in->target);
                buf_ch(&line, ';');
                bc_lw_line(lw, off, line.data, line.len);
                continue;
            }
            if (!strcmp(n, "ret")) {
                buf_reset(&line);
                if (st.sp > 0) {
                    bc_clr_pop(&st, &a);
                    buf_lit(&line, "return "); buf_put(&line, a.data, a.len);
                    buf_ch(&line, ';');
                } else {
                    buf_lit(&line, "return;");
                }
                bc_lw_line(lw, off, line.data, line.len);
                continue;
            }
            if (!strcmp(n, "throw") || !strcmp(n, "rethrow")) {
                buf_reset(&line);
                if (st.sp > 0) {
                    bc_clr_pop(&st, &a);
                    buf_lit(&line, "throw "); buf_put(&line, a.data, a.len);
                    buf_ch(&line, ';');
                } else buf_lit(&line, "throw;");
                bc_lw_line(lw, off, line.data, line.len);
                continue;
            }
            if (!strcmp(n, "ldlen")) {
                bc_clr_pop(&st, &a);
                buf_reset(&e);
                buf_lit(&e, "len("); buf_put(&e, a.data, a.len); buf_ch(&e, ')');
                bc_clr_push(&st, e.data, e.len);
                continue;
            }
            if (!strcmp(n, "newarr")) {
                bc_clr_pop(&st, &a);
                buf_reset(&e);
                buf_lit(&e, "newarr "); buf_put(&e, ops.data, ops.len);
                buf_ch(&e, '['); buf_put(&e, a.data, a.len); buf_ch(&e, ']');
                bc_clr_push(&st, e.data, e.len);
                continue;
            }
            if (!strncmp(n, "ldelem", 6)) {
                bc_clr_pop(&st, &b);
                bc_clr_pop(&st, &a);
                buf_reset(&e);
                buf_put(&e, a.data, a.len); buf_ch(&e, '[');
                buf_put(&e, b.data, b.len); buf_ch(&e, ']');
                bc_clr_push(&st, e.data, e.len);
                continue;
            }
            if (!strncmp(n, "stelem", 6)) {
                bc_clr_pop(&st, &a);
                bc_clr_pop(&st, &b);
                bc_clr_pop(&st, &e);
                buf_reset(&line);
                buf_put(&line, e.data, e.len); buf_ch(&line, '[');
                buf_put(&line, b.data, b.len); buf_lit(&line, "] = ");
                buf_put(&line, a.data, a.len); buf_ch(&line, ';');
                bc_lw_line(lw, off, line.data, line.len);
                continue;
            }
            if (!strcmp(n, "box") || !strcmp(n, "unbox")
                || !strcmp(n, "unbox.any") || !strcmp(n, "castclass")
                || !strcmp(n, "isinst")) {
                bc_clr_pop(&st, &a);
                buf_reset(&e);
                buf_ch(&e, '('); buf_lit(&e, n); buf_ch(&e, ' ');
                buf_put(&e, ops.data, ops.len); buf_lit(&e, ")");
                buf_put(&e, a.data, a.len);
                bc_clr_push(&st, e.data, e.len);
                continue;
            }
            if (!strcmp(n, "ldind.i1") || !strcmp(n, "ldind.u1")
                || !strcmp(n, "ldind.i2") || !strcmp(n, "ldind.u2")
                || !strcmp(n, "ldind.i4") || !strcmp(n, "ldind.u4")
                || !strcmp(n, "ldind.i8") || !strcmp(n, "ldind.i")
                || !strcmp(n, "ldind.r4") || !strcmp(n, "ldind.r8")
                || !strcmp(n, "ldind.ref")) {
                bc_clr_unop(&st, "*");
                continue;
            }
            if (!strcmp(n, "stind.i1") || !strcmp(n, "stind.i2")
                || !strcmp(n, "stind.i4") || !strcmp(n, "stind.i8")
                || !strcmp(n, "stind.i") || !strcmp(n, "stind.r4")
                || !strcmp(n, "stind.r8") || !strcmp(n, "stind.ref")) {
                bc_clr_pop(&st, &a);
                bc_clr_pop(&st, &b);
                buf_reset(&line);
                buf_lit(&line, "*("); buf_put(&line, b.data, b.len);
                buf_lit(&line, ") = "); buf_put(&line, a.data, a.len);
                buf_ch(&line, ';');
                bc_lw_line(lw, off, line.data, line.len);
                continue;
            }
            if (!strcmp(n, "initobj")) {
                bc_clr_pop(&st, &a);
                buf_reset(&line);
                buf_lit(&line, "*("); buf_put(&line, a.data, a.len);
                buf_lit(&line, ") = default("); buf_put(&line, ops.data, ops.len);
                buf_lit(&line, ");");
                bc_lw_line(lw, off, line.data, line.len);
                continue;
            }
            /* Explicit fallback rather than guessing semantics. */
            buf_reset(&line);
            buf_put(&line, mn.data, mn.len);
            if (ops.len) { buf_ch(&line, ' '); buf_put(&line, ops.data, ops.len); }
            buf_ch(&line, ';');
            bc_lw_line(lw, off, line.data, line.len);
        }
    }
    bc_clr_stack_free(&st);
    free(line.data); free(ops.data); free(a.data); free(b.data);
    free(e.data); free(mn.data);
}

static int bc_clr_detail(Buf *out, const uint8_t *map, size_t sz, uint64_t cursor,
                         uint64_t limit, uint64_t line_limit,
                         const uint8_t *selector, size_t selector_len)
{
    ClrMeta c;
    if (!bc_clr_parse_cached(map, sz, &c))
        return AN_ERR_FORMAT;
    uint64_t target = 0;
    uint64_t sel_index = 0;
    if (bc_selector_index(selector, selector_len, &sel_index)) {
        if (sel_index < c.rows[6]) target = sel_index + 1;
    } else {
        uint64_t first_sub = 0;
        for (uint32_t row = 1; row <= c.rows[6]; ++row) {
            int exact = 0;
            if (!bc_clr_method_matches(&c, row, selector, selector_len, &exact))
                continue;
            if (exact) { target = row; break; }
            if (!first_sub) first_sub = row;
        }
        if (!target) target = first_sub;
    }
    if (!target)
        return AN_ERR_NOT_FOUND;
    if (limit == 0) limit = 64;
    if (limit > 512) limit = 512;
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_hex_field(out, "size", sz, &f);
    buf_key(out, "format", &f);
    buf_json_cstr(out, "CLR", 3);
    buf_key(out, "runtime_version", &f);
    buf_json_cstr(out, c.version_set ? c.version : "",
                  strlen(c.version_set ? c.version : ""));
    const uint8_t *an = NULL;
    size_t anl = 0;
    bc_clr_assembly_name(&c, &an, &anl);
    if (anl) buf_str_field(out, "assembly", an, anl, &f);
    buf_key(out, "method", &f);
    bc_clr_emit_method_obj(out, &c, (uint32_t)target);
    ClrMethodRow m;
    clr_method_parts(&c, (uint32_t)target, &m);
    ClrBody body;
    int has_code = (m.impl_flags & 3u) == 0 && m.rva
                   && clr_method_body(&c, (uint32_t)target, &body) && body.valid;
    if (!has_code) {
        const char *sr = (m.impl_flags & 3u) == 1 ? "native"
                       : (m.impl_flags & 3u) == 3 ? "runtime"
                       : ((m.flags & 0x2000u) ? "pinvoke" : "no_code");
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
        buf_json_cstr(out, sr, strlen(sr));
        buf_ch(out, '}');
        return AN_OK;
    }
    BcCode bc;
    bc_clr_decode(&c, &body, &bc);
    BcCfg cfg;
    if (!bc_cfg_build(&bc, &cfg)) {
        bc_code_free(&bc);
        return AN_ERR_OOM;
    }
    if (cursor > bc.nins) {
        bc_cfg_free(&cfg);
        bc_code_free(&bc);
        return AN_ERR_CURSOR;
    }
    buf_bool_field(out, "has_code", 1, &f);
    bc_emit_insn_page(out, &f, &bc, cursor, limit, bc_clr_format, &c);
    bc_emit_blocks(out, &f, &bc, &cfg);
    bc_emit_handlers(out, &f, &bc);
    bc_emit_pseudocode(out, &f, &bc, &cfg, line_limit, bc_clr_pseudo, &c);
    if (bc.decode_errors) buf_dec_field(out, "decode_errors", bc.decode_errors, &f);
    if (bc.unsupported) buf_dec_field(out, "unsupported_opcodes", bc.unsupported, &f);
    if (bc.truncated) buf_bool_field(out, "truncated", 1, &f);
    buf_key(out, "stop_reason", &f);
    const char *sr = bc.stop_reason ? bc.stop_reason : "complete";
    buf_json_cstr(out, sr, strlen(sr));
    buf_ch(out, '}');
    bc_cfg_free(&cfg);
    bc_code_free(&bc);
    return AN_OK;
}
