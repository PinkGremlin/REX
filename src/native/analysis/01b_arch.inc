/* Architecture abstraction and ARM/Thumb mapping-symbol tracking. */

typedef struct {
    uint64_t addr;
    uint8_t thumb;
} ArmMapSym;

static int capstone_mode_for_arch(int arch, int thumb, int *ca, int *mode)
{
    switch (arch) {
    case REX_ARCH_X86_64: *ca = CS_ARCH_X86; *mode = CS_MODE_64; return 1;
    case REX_ARCH_X86_32: *ca = CS_ARCH_X86; *mode = CS_MODE_32; return 1;
    case REX_ARCH_ARM: *ca = CS_ARCH_ARM; *mode = thumb ? CS_MODE_THUMB : CS_MODE_ARM; return 1;
    case REX_ARCH_AARCH64: *ca = CS_ARCH_ARM64; *mode = CS_MODE_ARM; return 1;
    default: return 0;
    }
}

static int emit_arch_ir_query(Buf *out, uint64_t va, uint64_t limit);

static int arch_is_x86(void)
{
    return G.arch == REX_ARCH_X86_64 || G.arch == REX_ARCH_X86_32;
}

static int arch_is_arm(void)
{
    return G.arch == REX_ARCH_ARM || G.arch == REX_ARCH_AARCH64;
}

static int arch_ptr_bytes(void)
{
    return (G.arch == REX_ARCH_X86_64 || G.arch == REX_ARCH_AARCH64) ? 8 : 4;
}

/* Mapping symbols ($a/$t/$d) give exact ARM/Thumb boundaries in non-stripped
   images. Stripped images fall back to the ELF entry point's T bit. */
static ArmMapSym *g_arm_map;
static size_t g_narm_map, g_caparm_map;
static int g_arm_map_loaded;

static int arm_map_cmp(const void *a, const void *b)
{
    const ArmMapSym *x = a, *y = b;
    if (x->addr < y->addr) return -1;
    if (x->addr > y->addr) return 1;
    return 0;
}

static void arm_map_reset(void)
{
    free(g_arm_map);
    g_arm_map = NULL;
    g_narm_map = g_caparm_map = 0;
    g_arm_map_loaded = 0;
}

static void arm_map_add(uint64_t addr, int thumb)
{
    if (g_narm_map == g_caparm_map) {
        size_t nc = g_caparm_map ? g_caparm_map * 2 : 64;
        ArmMapSym *ns = realloc(g_arm_map, nc * sizeof *ns);
        if (!ns) return;
        g_arm_map = ns;
        g_caparm_map = nc;
    }
    if (g_narm_map) {
        ArmMapSym *last = &g_arm_map[g_narm_map - 1];
        if (last->addr == addr) {
            last->thumb = (uint8_t)thumb;
            return;
        }
    }
    g_arm_map[g_narm_map++] = (ArmMapSym){ addr, (uint8_t)thumb };
}

static void arm_map_load(void)
{
    if (g_arm_map_loaded)
        return;
    g_arm_map_loaded = 1;
    if (G.arch != REX_ARCH_ARM)
        return;
    load_sections();
    if (!G.sec_valid || !G.secs)
        return;
    uint32_t syment = elf_sym_entsize();
    for (size_t si = 0; si < G.shnum && g_narm_map < 4096; ++si) {
        const RexSec *ss = &G.secs[si];
        if ((ss->type != 2 && ss->type != 11) || ss->entsize != syment
            || ss->off > G.size || ss->size > G.size - ss->off)
            continue;
        const RexSec *strsec = section_by_index(ss->link);
        if (!strsec || strsec->type != 3 || strsec->off > G.size
            || strsec->size > G.size - strsec->off)
            continue;
        uint64_t count = ss->size / syment;
        const uint8_t *tab = G.map + ss->off;
        const uint8_t *str = G.map + strsec->off;
        size_t strsz = (size_t)strsec->size;
        for (uint64_t i = 0; i < count && g_narm_map < 4096; ++i) {
            const uint8_t *p = tab + i * syment;
            uint32_t no = elf_sym_name(p);
            if (no >= strsz)
                continue;
            const uint8_t *nm = NULL;
            size_t nl = 0;
            str_at(str, strsz, no, &nm, &nl);
            if (nl < 2 || nm[0] != '$')
                continue;
            int thumb = -1;
            if (nm[1] == 't' || nm[1] == 'a') {
                if (nm[1] == 'a' && nm[1] != 't') thumb = 0;
                else if (nm[1] == 't') thumb = 1;
                else thumb = 0;
            } else if (nm[1] == 'd') {
                thumb = -1;
            } else {
                continue;
            }
            if (thumb < 0)
                continue;
            uint64_t val = elf_sym_value(p);
            if (G.e_type == 1 && elf_sym_shndx(p) < G.shnum) {
                const RexSec *sc = &G.secs[elf_sym_shndx(p)];
                if (sc->flags & 2) val += sc->addr;
            }
            arm_map_add(val & ~1ull, thumb);
        }
    }
    if (g_narm_map > 1)
        qsort(g_arm_map, g_narm_map, sizeof *g_arm_map, arm_map_cmp);
}

static int arm_thumb_at(uint64_t va)
{
    if (G.arch != REX_ARCH_ARM)
        return 0;
    if (va & 1)
        return 1;
    arm_map_load();
    if (g_narm_map) {
        size_t lo = 0, hi = g_narm_map;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (g_arm_map[mid].addr <= va) lo = mid + 1;
            else hi = mid;
        }
        if (lo > 0)
            return g_arm_map[lo - 1].thumb;
    }
    return G.thumb_entry;
}

static int arch_insn_is_call(const cs_insn *ci)
{
    if (!ci) return 0;
    if (insn_has_group(ci, CS_GRP_CALL)) return 1;
    if (G.arch == REX_ARCH_X86_64 || G.arch == REX_ARCH_X86_32)
        return ci->id == X86_INS_CALL;
    if (G.arch == REX_ARCH_ARM)
        return !strcmp(ci->mnemonic, "bl") || !strcmp(ci->mnemonic, "blx");
    if (G.arch == REX_ARCH_AARCH64)
        return !strcmp(ci->mnemonic, "bl") || !strcmp(ci->mnemonic, "blr")
            || !strcmp(ci->mnemonic, "blraa") || !strcmp(ci->mnemonic, "blrab");
    return 0;
}

static int arch_insn_is_jump(const cs_insn *ci)
{
    if (!ci) return 0;
    if (insn_has_group(ci, CS_GRP_JUMP)) return 1;
    if (G.arch == REX_ARCH_ARM || G.arch == REX_ARCH_AARCH64) {
        const char *m = ci->mnemonic;
        if (!strcmp(m, "b") || !strcmp(m, "b.w") || !strcmp(m, "bx")
            || !strcmp(m, "br") || !strcmp(m, "cbz") || !strcmp(m, "cbnz")
            || !strcmp(m, "tbz") || !strcmp(m, "tbnz") || !strcmp(m, "tbb")
            || !strcmp(m, "tbh"))
            return 1;
        if (G.arch == REX_ARCH_ARM) {
            static const char *const cc[] = {
                "beq","bne","bcs","bhs","bcc","blo","bmi","bpl","bvs","bvc",
                "bhi","bls","bge","blt","bgt","ble","bal"
            };
            for (size_t i = 0; i < sizeof cc / sizeof cc[0]; ++i)
                if (!strcmp(m, cc[i])) return 1;
            return 0;
        }
        return !strncmp(m, "b.", 2);
    }
    return 0;
}

static int arch_insn_is_ret(const cs_insn *ci)
{
    if (!ci) return 0;
    if (insn_has_group(ci, CS_GRP_RET)) return 1;
    if (G.arch == REX_ARCH_X86_64 || G.arch == REX_ARCH_X86_32)
        return ci->id == X86_INS_RET || ci->id == X86_INS_RETF
            || ci->id == X86_INS_IRET || ci->id == X86_INS_IRETD
            || ci->id == X86_INS_IRETQ;
    if (G.arch == REX_ARCH_ARM) {
        if (!strncmp(ci->mnemonic, "pop", 3) && strstr(ci->op_str, "pc"))
            return 1;
        if (!strcmp(ci->mnemonic, "bx") && !strcmp(ci->op_str, "lr"))
            return 1;
        if (!strcmp(ci->mnemonic, "mov") && !strcmp(ci->op_str, "pc, lr"))
            return 1;
        return 0;
    }
    if (G.arch == REX_ARCH_AARCH64)
        return !strcmp(ci->mnemonic, "ret");
    return 0;
}

static int arch_insn_is_uncond_jmp(const cs_insn *ci)
{
    if (!ci) return 0;
    if (G.arch == REX_ARCH_X86_64 || G.arch == REX_ARCH_X86_32)
        return ci->id == X86_INS_JMP;
    if (G.arch == REX_ARCH_ARM)
        return !strcmp(ci->mnemonic, "b") || !strcmp(ci->mnemonic, "b.w")
            || !strcmp(ci->mnemonic, "bx") || !strcmp(ci->mnemonic, "bxj");
    if (G.arch == REX_ARCH_AARCH64)
        return !strcmp(ci->mnemonic, "b") || !strcmp(ci->mnemonic, "br");
    return 0;
}

static int arch_insn_is_terminal(const cs_insn *ci)
{
    if (!ci) return 0;
    if (G.arch == REX_ARCH_X86_64 || G.arch == REX_ARCH_X86_32)
        return ci->id == X86_INS_UD2 || ci->id == X86_INS_HLT
            || ci->id == X86_INS_INT3 || ci->id == X86_INS_RET
            || ci->id == X86_INS_IRET || ci->id == X86_INS_IRETQ;
    if (G.arch == REX_ARCH_ARM) {
        return !strcmp(ci->mnemonic, "udf") || !strcmp(ci->mnemonic, "svc")
            || !strcmp(ci->mnemonic, "bkpt") || !strcmp(ci->mnemonic, "wfi");
    }
    if (G.arch == REX_ARCH_AARCH64)
        return !strcmp(ci->mnemonic, "brk") || !strcmp(ci->mnemonic, "hlt")
            || !strcmp(ci->mnemonic, "udf");
    return 0;
}

static int arch_insn_imm_target(const cs_insn *ci, uint64_t *target)
{
    if (!ci || !ci->detail)
        return 0;
    if (G.arch == REX_ARCH_X86_64 || G.arch == REX_ARCH_X86_32) {
        const cs_x86 *x = &ci->detail->x86;
        if (x->op_count < 1 || x->operands[0].type != X86_OP_IMM)
            return 0;
        *target = (uint64_t)x->operands[0].imm;
        uint64_t next = ci->address + ci->size;
        uint64_t off = x->encoding.imm_offset;
        uint64_t field = off && off + 4 <= ci->size
            ? ci->address + off : ci->size >= 4 ? next - 4 : next;
        uint64_t resolved = 0;
        if (G.coff_object && coff_reloc_target(ci->address, field, &resolved)) {
            *target = resolved;
        } else if (etrel_rip_target(ci->address, field, next, &resolved)) {
            *target = resolved;
        } else if (G.e_type == 1 && arch_insn_is_call(ci) && *target == next) {
            return 0; /* PIC thunk call to the next instruction */
        }
        return 1;
    }
    if (G.arch == REX_ARCH_ARM) {
        const cs_arm *a = &ci->detail->arm;
        for (int i = (int)a->op_count - 1; i >= 0; --i) {
            if (a->operands[i].type == ARM_OP_IMM) {
                uint64_t tgt = (uint64_t)a->operands[i].imm & ~1ull;
                uint64_t resolved = 0;
                if (etrel_rip_target(ci->address, ci->address,
                                     ci->address + ci->size, &resolved))
                    tgt = resolved;
                *target = tgt;
                return 1;
            }
        }
        return 0;
    }
    if (G.arch == REX_ARCH_AARCH64) {
        const cs_arm64 *a = &ci->detail->arm64;
        for (int i = (int)a->op_count - 1; i >= 0; --i) {
            if (a->operands[i].type == ARM64_OP_IMM) {
                uint64_t tgt = (uint64_t)a->operands[i].imm;
                uint64_t resolved = 0;
                if (etrel_rip_target(ci->address, ci->address,
                                     ci->address + ci->size, &resolved))
                    tgt = resolved;
                *target = tgt;
                return 1;
            }
        }
        return 0;
    }
    return 0;
}

static int arch_insn_direct_call_target(const cs_insn *ci, uint64_t *target)
{
    if (!arch_insn_is_call(ci))
        return 0;
    if (arch_insn_imm_target(ci, target))
        return 1;
    if (G.arch == REX_ARCH_X86_64) {
        /* Existing x86 prefix-aware E8 direct-call decoding. */
        const uint8_t *b = ci->bytes;
        size_t k = 0;
        while (k < ci->size && (b[k] == 0x66 || b[k] == 0x67 || b[k] == 0x2e
                                || b[k] == 0x3e || b[k] == 0x64 || b[k] == 0x65))
            k++;
        if (k + 5 == ci->size && b[k] == 0xe8) {
            int32_t rel = (int32_t)((uint32_t)b[k + 1] | ((uint32_t)b[k + 2] << 8)
                                    | ((uint32_t)b[k + 3] << 16) | ((uint32_t)b[k + 4] << 24));
            uint64_t next = ci->address + ci->size;
            *target = next + rel;
            return 1;
        }
    }
    return 0;
}



/* Classify an instruction operand reference to target.
   kind: 1 = pc-relative, 2 = immediate/branch, 3 = absolute memory. */
static int arch_insn_ref_kind(const cs_insn *ci, uint64_t target, uint8_t *kind)
{
    if (!ci || !ci->detail)
        return 0;
    if (G.arch == REX_ARCH_X86_64 || G.arch == REX_ARCH_X86_32) {
        const cs_x86 *x = &ci->detail->x86;
        for (uint8_t i = 0; i < x->op_count; ++i) {
            const cs_x86_op *op = &x->operands[i];
            if (op->type == X86_OP_MEM) {
                if (op->mem.base == X86_REG_RIP &&
                    (uint64_t)(ci->address + ci->size + (uint64_t)op->mem.disp) == target) {
                    *kind = 1;
                    return 1;
                }
                if (op->mem.base == X86_REG_INVALID && op->mem.index == X86_REG_INVALID &&
                    (uint64_t)op->mem.disp == target) {
                    *kind = 3;
                    return 1;
                }
            } else if (op->type == X86_OP_IMM && (uint64_t)op->imm == target) {
                *kind = 2;
                return 1;
            }
        }
        return 0;
    }
    if (G.arch == REX_ARCH_ARM) {
        const cs_arm *a = &ci->detail->arm;
        int thumb = arm_thumb_at(ci->address);
        uint64_t pc = ci->address + (thumb ? 4u : 8u);
        if (thumb) pc &= ~3ull;
        for (uint8_t i = 0; i < a->op_count; ++i) {
            const cs_arm_op *op = &a->operands[i];
            if (op->type == ARM_OP_MEM) {
                if (op->mem.base == ARM_REG_PC) {
                    int64_t disp = op->mem.disp;
                    if (op->subtracted) disp = -disp;
                    if ((uint64_t)((int64_t)pc + disp) == target) {
                        *kind = 1;
                        return 1;
                    }
                } else if (op->mem.base == ARM_REG_INVALID
                           && op->mem.index == ARM_REG_INVALID) {
                    if ((uint64_t)(int64_t)op->mem.disp == target) {
                        *kind = 3;
                        return 1;
                    }
                }
            } else if (op->type == ARM_OP_IMM) {
                uint64_t v = (uint64_t)op->imm;
                if (v == target || (v & ~1ull) == target) {
                    *kind = 2;
                    return 1;
                }
            }
        }
        return 0;
    }
    if (G.arch == REX_ARCH_AARCH64) {
        const cs_arm64 *a = &ci->detail->arm64;
        for (uint8_t i = 0; i < a->op_count; ++i) {
            const cs_arm64_op *op = &a->operands[i];
            if (op->type == ARM64_OP_MEM) {
                if (op->mem.base == ARM64_REG_INVALID
                    && op->mem.index == ARM64_REG_INVALID
                    && (uint64_t)(int64_t)op->mem.disp == target) {
                    *kind = 3;
                    return 1;
                }
            } else if (op->type == ARM64_OP_IMM) {
                uint64_t v = (uint64_t)op->imm;
                if (v == target) {
                    *kind = 2;
                    return 1;
                }
            }
        }
        return 0;
    }
    return 0;
}

/* Collect candidate mapped addresses referenced by one instruction.
   Returns count up to max. */
static int arch_insn_collect_refs(const cs_insn *ci, uint64_t *out, int max)
{
    int n = 0;
    if (!ci || !ci->detail || max <= 0)
        return 0;
    if (G.arch == REX_ARCH_X86_64 || G.arch == REX_ARCH_X86_32) {
        const cs_x86 *x = &ci->detail->x86;
        for (uint8_t oi = 0; oi < x->op_count && n < max; ++oi) {
            const cs_x86_op *op = &x->operands[oi];
            uint64_t t = 0;
            if (op->type == X86_OP_IMM) {
                t = (uint64_t)op->imm;
            } else if (op->type == X86_OP_MEM) {
                if (op->mem.base == X86_REG_RIP)
                    t = (uint64_t)(ci->address + ci->size + (uint64_t)op->mem.disp);
                else if (op->mem.base == X86_REG_INVALID
                         && op->mem.index == X86_REG_INVALID)
                    t = (uint64_t)op->mem.disp;
            }
            if (t)
                out[n++] = t;
        }
        return n;
    }
    if (G.arch == REX_ARCH_ARM) {
        const cs_arm *a = &ci->detail->arm;
        int thumb = arm_thumb_at(ci->address);
        uint64_t pc = ci->address + (thumb ? 4u : 8u);
        if (thumb) pc &= ~3ull;
        for (uint8_t oi = 0; oi < a->op_count && n < max; ++oi) {
            const cs_arm_op *op = &a->operands[oi];
            uint64_t t = 0;
            if (op->type == ARM_OP_IMM) {
                t = (uint64_t)op->imm;
            } else if (op->type == ARM_OP_MEM && op->mem.base == ARM_REG_PC) {
                int64_t disp = op->mem.disp;
                if (op->subtracted) disp = -disp;
                t = (uint64_t)((int64_t)pc + disp);
            } else if (op->type == ARM_OP_MEM
                       && op->mem.base == ARM_REG_INVALID
                       && op->mem.index == ARM_REG_INVALID) {
                t = (uint64_t)(int64_t)op->mem.disp;
            }
            if (t)
                out[n++] = t;
        }
        return n;
    }
    if (G.arch == REX_ARCH_AARCH64) {
        const cs_arm64 *a = &ci->detail->arm64;
        for (uint8_t oi = 0; oi < a->op_count && n < max; ++oi) {
            const cs_arm64_op *op = &a->operands[oi];
            uint64_t t = 0;
            if (op->type == ARM64_OP_IMM)
                t = (uint64_t)op->imm;
            else if (op->type == ARM64_OP_MEM
                     && op->mem.base == ARM64_REG_INVALID
                     && op->mem.index == ARM64_REG_INVALID)
                t = (uint64_t)(int64_t)op->mem.disp;
            if (t)
                out[n++] = t;
        }
        return n;
    }
    return 0;
}
