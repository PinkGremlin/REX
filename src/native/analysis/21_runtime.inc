/* Explicit runtime launch (ptrace) and bounded concrete emulation. */
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <signal.h>

static uint64_t runtime_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

static int runtime_wait_timeout(pid_t pid, int *status, uint64_t timeout_ms)
{
    uint64_t start = runtime_now_ms();
    for (;;) {
        pid_t r = waitpid(pid, status, WNOHANG);
        if (r == pid) return 1;
        if (r < 0) return -1;
        if (runtime_now_ms() - start >= timeout_ms) return 0;
        struct timespec sl = { .tv_sec = 0, .tv_nsec = 2000000 };
        nanosleep(&sl, NULL);
    }
}

static int debug_find_mapping(pid_t pid, const char *path, uint64_t *base_out, uint64_t *bias_out)
{
    char pp[64];
    snprintf(pp, sizeof pp, "/proc/%d/maps", (int)pid);
    FILE *f = fopen(pp, "r");
    if (!f) return 0;
    const char *bn = strrchr(path, '/');
    bn = bn ? bn + 1 : path;
    char line[2048];
    uint64_t base = 0, off0 = 0;
    int found = 0;
    while (fgets(line, sizeof line, f)) {
        char perms[8], file[1800];
        unsigned long long start = 0, end = 0, off = 0, inode = 0;
        file[0] = 0;
        int n = sscanf(line, "%llx-%llx %7s %llx %*x:%*x %llu %1799[^\n]",
                       &start, &end, perms, &off, &inode, file);
        if (n >= 5 && strstr(file, bn)) {
            if (off == 0 && !found) { base = start; off0 = off; found = 1; break; }
        }
    }
    fclose(f);
    if (!found) return 0;
    *base_out = base;
    *bias_out = off0 ? 0 : base;
    return 1;
}

static int debug_elf_info(const char *path, uint64_t *entry_out, uint16_t *type_out,
                          uint64_t *min_vaddr_out)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    uint8_t h[64];
    ssize_t r = read(fd, h, sizeof h);
    if (r != 64 || h[0] != 0x7f || h[1] != 'E' || h[2] != 'L' || h[3] != 'F'
        || h[4] != 2 || h[5] != 1) { close(fd); return 0; }
    *entry_out = rex_rd64(h + 24);
    *type_out = rex_rd16(h + 16);
    uint64_t phoff = rex_rd64(h + 32);
    uint16_t phent = rex_rd16(h + 54), phnum = rex_rd16(h + 56);
    *min_vaddr_out = 0;
    if (phoff && phent == 56 && phnum && phoff <= (1ull << 20) && phnum < 1024) {
        uint8_t ph[56];
        uint64_t mn = UINT64_MAX;
        for (uint16_t i = 0; i < phnum; ++i) {
            if (pread(fd, ph, 56, (off_t)(phoff + (uint64_t)i * 56)) != 56) break;
            if (rex_rd32(ph) == 1) {
                uint64_t v = rex_rd64(ph + 16);
                if (v < mn) mn = v;
            }
        }
        if (mn != UINT64_MAX) *min_vaddr_out = mn;
    }
    close(fd);
    return 1;
}

static int emit_debug_query(Buf *out, const uint8_t *path, size_t path_len,
                            uint64_t break_va, uint64_t steps, uint64_t timeout_ms,
                            const uint8_t *argstr, size_t arg_len)
{
    if (!path || path_len == 0 || path_len >= 4096) return AN_ERR_ARGS;
    char pathc[4096];
    memcpy(pathc, path, path_len); pathc[path_len] = 0;
    if (steps > 64) steps = 64;
    if (timeout_ms == 0) timeout_ms = 2000;
    if (timeout_ms > 30000) timeout_ms = 30000;
    uint64_t entry = 0, minva = 0; uint16_t etype = 0;
    if (!debug_elf_info(pathc, &entry, &etype, &minva)) return AN_ERR_NOT_ELF;
    char argbuf[2048];
    if (arg_len >= sizeof argbuf) arg_len = sizeof argbuf - 1;
    if (argstr) memcpy(argbuf, argstr, arg_len);
    argbuf[arg_len] = 0;
    char *argv[24];
    int argc = 0;
    argv[argc++] = pathc;
    char *ap = argbuf;
    while (*ap && argc < 23) {
        char *sep = strchr(ap, '|');
        if (sep) *sep = 0;
        if (*ap) argv[argc++] = ap;
        if (!sep) break;
        ap = sep + 1;
    }
    argv[argc] = NULL;
    pid_t pid = fork();
    if (pid < 0) return AN_ERR_IO;
    if (pid == 0) {
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) { dup2(dn, 1); dup2(dn, 2); close(dn); }
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        execv(pathc, argv);
        _exit(127);
    }
    int status = 0;
    int w = runtime_wait_timeout(pid, &status, timeout_ms);
    if (w <= 0 || !WIFSTOPPED(status)) {
        if (w == 0) kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
        buf_lit(out, "{\"schema_version\":1,\"hit\":false,\"timed_out\":");
        buf_lit(out, w == 0 ? "true" : "false");
        buf_lit(out, ",\"launched\":true}");
        return AN_OK;
    }
    uint64_t base = 0, bias = 0;
    debug_find_mapping(pid, pathc, &base, &bias);
    if (etype == 3 && minva) bias = base >= minva ? base - minva : 0;
    else bias = 0;
    uint64_t static_va = break_va ? break_va : entry;
    uint64_t bp_va = static_va + bias;
    long orig = ptrace(PTRACE_PEEKDATA, pid, (void *)(uintptr_t)bp_va, NULL);
    if (orig == -1) {
        kill(pid, SIGKILL); waitpid(pid, &status, 0);
        return AN_ERR_UNMAPPED;
    }
    long patched = (orig & ~0xffL) | 0xccL;
    if (ptrace(PTRACE_POKEDATA, pid, (void *)(uintptr_t)bp_va, (void *)(uintptr_t)patched) != 0) {
        kill(pid, SIGKILL); waitpid(pid, &status, 0);
        return AN_ERR_IO;
    }
    ptrace(PTRACE_CONT, pid, NULL, NULL);
    w = runtime_wait_timeout(pid, &status, timeout_ms);
    int hit = 0, timedout = 0;
    struct user_regs_struct regs;
    memset(&regs, 0, sizeof regs);
    if (w == 0) {
        timedout = 1;
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
    } else if (w > 0 && WIFSTOPPED(status)) {
        if (ptrace(PTRACE_GETREGS, pid, NULL, &regs) == 0
            && regs.rip == bp_va + 1) {
            hit = 1;
            ptrace(PTRACE_POKEDATA, pid, (void *)(uintptr_t)bp_va, (void *)(uintptr_t)orig);
            regs.rip = bp_va;
            ptrace(PTRACE_SETREGS, pid, NULL, &regs);
        }
    }
    uint64_t stack_words[4] = {0};
    if (hit) {
        for (int i = 0; i < 4; ++i) {
            errno = 0;
            long v = ptrace(PTRACE_PEEKDATA, pid, (void *)(uintptr_t)(regs.rsp + (uint64_t)i * 8), NULL);
            stack_words[i] = errno ? 0 : (uint64_t)v;
        }
    }
    uint64_t trace_rip[64], trace_rax[64], trace_rsp[64];
    int nsteps = 0;
    if (hit && steps > 0) {
        for (uint64_t i = 0; i < steps; ++i) {
            if (ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL) != 0) break;
            int st2 = 0;
            int w2 = runtime_wait_timeout(pid, &st2, timeout_ms);
            if (w2 <= 0 || !WIFSTOPPED(st2)) { if (w2 == 0) timedout = 1; break; }
            if (ptrace(PTRACE_GETREGS, pid, NULL, &regs) != 0) break;
            trace_rip[nsteps] = regs.rip; trace_rax[nsteps] = regs.rax;
            trace_rsp[nsteps] = regs.rsp;
            nsteps++;
        }
    }
    if (WIFSTOPPED(status) || hit) { kill(pid, SIGKILL); waitpid(pid, &status, 0); }
    else if (WIFEXITED(status) || WIFSIGNALED(status)) { }
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_bool_field(out, "hit", hit, &f);
    buf_bool_field(out, "timed_out", timedout, &f);
    buf_bool_field(out, "launched", 1, &f);
    buf_dec_field(out, "pid", (uint64_t)pid, &f);
    buf_hex_field(out, "break_va", static_va, &f);
    buf_hex_field(out, "runtime_breakpoint", bp_va, &f);
    buf_hex_field(out, "load_bias", bias, &f);
    buf_hex_field(out, "module_base", base, &f);
    buf_dec_field(out, "timeout_ms", timeout_ms, &f);
    if (hit) {
        buf_hex_field(out, "rip", regs.rip, &f);
        buf_hex_field(out, "rsp", regs.rsp, &f);
        buf_hex_field(out, "rbp", regs.rbp, &f);
        buf_hex_field(out, "rax", regs.rax, &f);
        buf_hex_field(out, "static_rip", regs.rip - bias, &f);
        buf_key(out, "stack", &f); buf_ch(out, '[');
        for (int i = 0; i < 4; ++i) {
            if (i) buf_ch(out, ',');
            buf_hex_str(out, stack_words[i]);
        }
        buf_ch(out, ']');
        buf_lit(out, ",\"trace\":[");
        for (int i = 0; i < nsteps; ++i) {
            if (i) buf_ch(out, ',');
            buf_ch(out, '{'); int tf = 1;
            buf_dec_field(out, "step", (uint64_t)(i + 1), &tf);
            buf_hex_field(out, "rip", trace_rip[i], &tf);
            buf_hex_field(out, "static_rip", trace_rip[i] - bias, &tf);
            buf_hex_field(out, "rax", trace_rax[i], &tf);
            buf_hex_field(out, "rsp", trace_rsp[i], &tf);
            buf_ch(out, '}');
        }
        buf_ch(out, ']');
    }
    buf_ch(out, '}');
    return AN_OK;
}

/* Bounded x86-64 concrete emulator for selected functions. */
typedef struct {
    uint64_t r[16];
    uint64_t flags; /* bit0 ZF, bit1 SF, bit2 CF, bit3 OF */
    uint64_t stack_base;
    size_t stack_size;
    uint8_t *stack;
    int fault;
    char fault_reason[64];
} Emu;

enum { ER_RAX, ER_RCX, ER_RDX, ER_RBX, ER_RSP, ER_RBP, ER_RSI, ER_RDI,
       ER_R8, ER_R9, ER_R10, ER_R11, ER_R12, ER_R13, ER_R14, ER_R15 };

static int emu_reg_idx(unsigned reg)
{
    switch (reg) {
    case X86_REG_RAX: case X86_REG_EAX: case X86_REG_AX: case X86_REG_AL: case X86_REG_AH: return ER_RAX;
    case X86_REG_RCX: case X86_REG_ECX: case X86_REG_CX: case X86_REG_CL: case X86_REG_CH: return ER_RCX;
    case X86_REG_RDX: case X86_REG_EDX: case X86_REG_DX: case X86_REG_DL: case X86_REG_DH: return ER_RDX;
    case X86_REG_RBX: case X86_REG_EBX: case X86_REG_BX: case X86_REG_BL: case X86_REG_BH: return ER_RBX;
    case X86_REG_RSP: case X86_REG_ESP: case X86_REG_SP: case X86_REG_SPL: return ER_RSP;
    case X86_REG_RBP: case X86_REG_EBP: case X86_REG_BP: case X86_REG_BPL: return ER_RBP;
    case X86_REG_RSI: case X86_REG_ESI: case X86_REG_SI: case X86_REG_SIL: return ER_RSI;
    case X86_REG_RDI: case X86_REG_EDI: case X86_REG_DI: case X86_REG_DIL: return ER_RDI;
    case X86_REG_R8: case X86_REG_R8D: case X86_REG_R8W: case X86_REG_R8B: return ER_R8;
    case X86_REG_R9: case X86_REG_R9D: case X86_REG_R9W: case X86_REG_R9B: return ER_R9;
    case X86_REG_R10: case X86_REG_R10D: case X86_REG_R10W: case X86_REG_R10B: return ER_R10;
    case X86_REG_R11: case X86_REG_R11D: case X86_REG_R11W: case X86_REG_R11B: return ER_R11;
    case X86_REG_R12: case X86_REG_R12D: case X86_REG_R12W: case X86_REG_R12B: return ER_R12;
    case X86_REG_R13: case X86_REG_R13D: case X86_REG_R13W: case X86_REG_R13B: return ER_R13;
    case X86_REG_R14: case X86_REG_R14D: case X86_REG_R14W: case X86_REG_R14B: return ER_R14;
    case X86_REG_R15: case X86_REG_R15D: case X86_REG_R15W: case X86_REG_R15B: return ER_R15;
    default: return -1;
    }
}

static int emu_mem_read(Emu *e, uint64_t addr, void *dst, size_t n)
{
    uint8_t *outb = dst;
    if (addr >= e->stack_base && addr < e->stack_base + e->stack_size
        && n <= e->stack_base + e->stack_size - addr) {
        memcpy(outb, e->stack + (addr - e->stack_base), n);
        return 1;
    }
    for (size_t i = 0; i < n; ++i) {
        uint64_t off = 0, span = 0;
        if (lookup_va_kind(addr + i, &off, &span) != AN_OK || off >= G.size) {
            e->fault = 1; snprintf(e->fault_reason, sizeof e->fault_reason, "unmapped_read");
            return 0;
        }
        outb[i] = G.map[off];
    }
    return 1;
}

static int emu_mem_write(Emu *e, uint64_t addr, const void *src, size_t n)
{
    const uint8_t *inb = src;
    if (addr >= e->stack_base && addr < e->stack_base + e->stack_size
        && n <= e->stack_base + e->stack_size - addr) {
        memcpy(e->stack + (addr - e->stack_base), inb, n);
        return 1;
    }
    e->fault = 1; snprintf(e->fault_reason, sizeof e->fault_reason, "write_outside_stack");
    return 0;
}

static uint64_t emu_reg_read(Emu *e, const cs_x86_op *op)
{
    int idx = emu_reg_idx(op->reg);
    if (idx < 0) return 0;
    uint64_t v = e->r[idx];
    switch (op->size) {
    case 1: return (op->reg == X86_REG_AH || op->reg == X86_REG_CH || op->reg == X86_REG_DH || op->reg == X86_REG_BH) ? (v >> 8) & 0xff : v & 0xff;
    case 2: return v & 0xffff;
    case 4: return v & 0xffffffffu;
    default: return v;
    }
}

static void emu_reg_write(Emu *e, const cs_x86_op *op, uint64_t v)
{
    int idx = emu_reg_idx(op->reg);
    if (idx < 0) return;
    switch (op->size) {
    case 1:
        if (op->reg == X86_REG_AH || op->reg == X86_REG_CH || op->reg == X86_REG_DH || op->reg == X86_REG_BH)
            e->r[idx] = (e->r[idx] & ~0xff00ull) | ((v & 0xff) << 8);
        else e->r[idx] = (e->r[idx] & ~0xffull) | (v & 0xff);
        break;
    case 2: e->r[idx] = (e->r[idx] & ~0xffffull) | (v & 0xffff); break;
    case 4: e->r[idx] = v & 0xffffffffu; break;
    default: e->r[idx] = v; break;
    }
}

static int emu_ea(Emu *e, const cs_x86 *x, const cs_x86_op *op, uint64_t insn_va, size_t insn_len, uint64_t *out)
{
    int64_t addr = op->mem.disp;
    int bidx = emu_reg_idx(op->mem.base);
    if (op->mem.base == X86_REG_RIP) addr += (int64_t)(insn_va + insn_len);
    else if (bidx >= 0) addr += (int64_t)e->r[bidx];
    int iidx = emu_reg_idx(op->mem.index);
    if (iidx >= 0) addr += (int64_t)(e->r[iidx] * (uint64_t)op->mem.scale);
    *out = (uint64_t)addr;
    (void)x;
    return 1;
}

static int emu_read_op(Emu *e, const cs_x86 *x, const cs_x86_op *op,
                       uint64_t insn_va, size_t insn_len, uint64_t *out)
{
    if (op->type == X86_OP_REG) { *out = emu_reg_read(e, op); return 1; }
    if (op->type == X86_OP_IMM) { *out = (uint64_t)op->imm; return 1; }
    if (op->type == X86_OP_MEM) {
        uint64_t addr = 0;
        emu_ea(e, x, op, insn_va, insn_len, &addr);
        uint64_t v = 0;
        if (!emu_mem_read(e, addr, &v, op->size > 8 ? 8 : op->size)) return 0;
        if (op->size == 4) v &= 0xffffffffu;
        *out = v;
        return 1;
    }
    return 0;
}

static int emu_write_op(Emu *e, const cs_x86 *x, const cs_x86_op *op,
                        uint64_t insn_va, size_t insn_len, uint64_t v)
{
    if (op->type == X86_OP_REG) { emu_reg_write(e, op, v); return 1; }
    if (op->type == X86_OP_MEM) {
        uint64_t addr = 0;
        emu_ea(e, x, op, insn_va, insn_len, &addr);
        size_t n = op->size > 8 ? 8 : op->size;
        return emu_mem_write(e, addr, &v, n);
    }
    return 0;
}

static void emu_set_logic_flags(Emu *e, uint64_t r, unsigned bits)
{
    uint64_t mask = bits == 64 ? ~0ull : ((1ull << bits) - 1);
    uint64_t sign = 1ull << (bits - 1);
    r &= mask;
    e->flags = (r == 0 ? 1 : 0) | ((r & sign) ? 2 : 0);
}

static void emu_set_add_flags(Emu *e, uint64_t a, uint64_t b, uint64_t r, unsigned bits, int sub)
{
    uint64_t mask = bits == 64 ? ~0ull : ((1ull << bits) - 1);
    a &= mask; b &= mask; r &= mask;
    uint64_t sign = 1ull << (bits - 1);
    int sa = (a & sign) != 0, sb = (b & sign) != 0, sr = (r & sign) != 0;
    int cf = sub ? a < b : r < a;
    int of = sub ? (sa != sb && sr != sa) : (sa == sb && sr != sa);
    e->flags = (r == 0 ? 1 : 0) | (sr ? 2 : 0) | (cf ? 4 : 0) | (of ? 8 : 0);
}

static int emu_jcc(int id, uint64_t flags)
{
    int zf = flags & 1, sf = (flags & 2) != 0, cf = (flags & 4) != 0, of = (flags & 8) != 0;
    switch (id) {
    case X86_INS_JE: return zf;
    case X86_INS_JNE: return !zf;
    case X86_INS_JL: return sf != of;
    case X86_INS_JGE: return sf == of;
    case X86_INS_JLE: return zf || sf != of;
    case X86_INS_JG: return !zf && sf == of;
    case X86_INS_JB: return cf;
    case X86_INS_JAE: return !cf;
    case X86_INS_JBE: return cf || zf;
    case X86_INS_JA: return !cf && !zf;
    case X86_INS_JS: return sf;
    case X86_INS_JNS: return !sf;
    default: return 0;
    }
}

static int emit_emu_query(Buf *out, uint64_t start_va, uint64_t max_steps,
                          const uint8_t *argstr, size_t arg_len)
{
    if (!start_va) return AN_ERR_ARGS;
    if (max_steps == 0) max_steps = 1024;
    if (max_steps > 16384) max_steps = 16384;
    uint64_t off = 0, span = 0;
    if (lookup_va_kind(start_va, &off, &span) != AN_OK || !span)
        return AN_ERR_UNMAPPED;
    Emu e;
    memset(&e, 0, sizeof e);
    e.stack_size = 65536;
    e.stack = calloc(1, e.stack_size);
    if (!e.stack) return AN_ERR_OOM;
    e.stack_base = 0x7ff000000000ull;
    uint64_t top = e.stack_base + e.stack_size - 8;
    e.r[ER_RSP] = top;
    uint64_t sentinel = 0xdeadbeefcafef00dull;
    memcpy(e.stack + (top - e.stack_base), &sentinel, 8);
    /* args comma-separated hex */
    char abuf[1024];
    if (arg_len >= sizeof abuf) arg_len = sizeof abuf - 1;
    if (argstr) memcpy(abuf, argstr, arg_len);
    abuf[arg_len] = 0;
    int argregs[6] = { ER_RDI, ER_RSI, ER_RDX, ER_RCX, ER_R8, ER_R9 };
    int ai = 0;
    char *ap = abuf;
    while (*ap && ai < 6) {
        char *comma = strchr(ap, ',');
        if (comma) *comma = 0;
        e.r[argregs[ai++]] = strtoull(ap, NULL, 0);
        if (!comma) break;
        ap = comma + 1;
    }
    csh h = 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) { free(e.stack); return AN_ERR_OOM; }
    cs_option(h, CS_OPT_SYNTAX, CS_OPT_SYNTAX_INTEL);
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    uint64_t rip = start_va;
    uint64_t steps = 0;
    int stop_code = 0; /* 0 complete, 1 step_limit, 2 unsupported, 3 fault, 4 decode */
    const char *reason = "complete";
    uint64_t last_rax = 0;
    Buf trace = {0};
    int trace_n = 0;
    while (steps < max_steps) {
        uint64_t boff = 0, bspan = 0;
        if (lookup_va_kind(rip, &boff, &bspan) != AN_OK || !bspan) {
            stop_code = 3; reason = "unmapped_pc"; e.fault = 1; break;
        }
        cs_insn *insn = NULL;
        size_t cnt = cs_disasm(h, G.map + boff, bspan < 15 ? (size_t)bspan : 15, rip, 0, &insn);
        if (cnt == 0) { stop_code = 4; reason = "decode_error"; free(trace.data); cs_close(&h); free(e.stack); return AN_ERR_ARGS; }
        const cs_insn *ci = &insn[0];
        uint64_t next = rip + ci->size;
        const cs_x86 *x = ci->detail ? &ci->detail->x86 : NULL;
        int id = ci->id;
        int did = 0;
        int width = 8;
        if (x) {
            if (x->op_count > 0 && x->operands[0].size) width = x->operands[0].size;
            if (width == 0) width = 8;
        }
        uint64_t a = 0, b = 0, r = 0;
        if (id == X86_INS_NOP || id == X86_INS_ENDBR64) {
            did = 1;
        } else if (id == X86_INS_MOV || id == X86_INS_MOVZX || id == X86_INS_MOVSX || id == X86_INS_MOVSXD) {
            if (x && x->op_count >= 2 && emu_read_op(&e, x, &x->operands[1], rip, ci->size, &a)) {
                if (id == X86_INS_MOVSX && width < 8) {
                    unsigned sb = x->operands[1].size * 8;
                    if (sb < 64) a = (uint64_t)((int64_t)(a << (64 - sb)) >> (64 - sb));
                }
                if (emu_write_op(&e, x, &x->operands[0], rip, ci->size, a)) did = 1;
            }
        } else if (id == X86_INS_LEA) {
            if (x && x->op_count >= 2 && x->operands[1].type == X86_OP_MEM) {
                uint64_t ea = 0;
                emu_ea(&e, x, &x->operands[1], rip, ci->size, &ea);
                if (emu_write_op(&e, x, &x->operands[0], rip, ci->size, ea)) did = 1;
            }
        } else if (id == X86_INS_ADD || id == X86_INS_SUB || id == X86_INS_CMP
                   || id == X86_INS_XOR || id == X86_INS_AND || id == X86_INS_OR
                   || id == X86_INS_TEST) {
            if (x && x->op_count >= 2 && emu_read_op(&e, x, &x->operands[0], rip, ci->size, &a)
                && emu_read_op(&e, x, &x->operands[1], rip, ci->size, &b)) {
                unsigned bits = width * 8;
                uint64_t mask = bits == 64 ? ~0ull : ((1ull << bits) - 1);
                if (id == X86_INS_ADD) { r = (a + b) & mask; emu_set_add_flags(&e, a, b, r, bits, 0); emu_write_op(&e, x, &x->operands[0], rip, ci->size, r); did = 1; }
                else if (id == X86_INS_SUB || id == X86_INS_CMP) { r = (a - b) & mask; emu_set_add_flags(&e, a, b, r, bits, 1); if (id == X86_INS_SUB) emu_write_op(&e, x, &x->operands[0], rip, ci->size, r); did = 1; }
                else if (id == X86_INS_XOR || id == X86_INS_AND || id == X86_INS_OR || id == X86_INS_TEST) {
                    r = id == X86_INS_XOR ? a ^ b : id == X86_INS_AND ? a & b : id == X86_INS_OR ? a | b : a & b;
                    r &= mask; emu_set_logic_flags(&e, r, bits);
                    if (id != X86_INS_TEST) emu_write_op(&e, x, &x->operands[0], rip, ci->size, r);
                    did = 1;
                }
            }
        } else if (id == X86_INS_IMUL) {
            if (x && x->op_count >= 2 && emu_read_op(&e, x, &x->operands[0], rip, ci->size, &a)
                && emu_read_op(&e, x, &x->operands[1], rip, ci->size, &b)) {
                int bits = width * 8;
                if (bits == 32) { int32_t aa = (int32_t)a, bb = (int32_t)b; r = (uint32_t)(aa * bb); emu_write_op(&e, x, &x->operands[0], rip, ci->size, r); e.flags = 0; did = 1; }
                else if (bits == 64) { r = (uint64_t)((int64_t)a * (int64_t)b); emu_write_op(&e, x, &x->operands[0], rip, ci->size, r); e.flags = 0; did = 1; }
                else if (bits == 16) { r = (uint16_t)((int16_t)a * (int16_t)b); emu_write_op(&e, x, &x->operands[0], rip, ci->size, r); e.flags = 0; did = 1; }
                else { r = (uint8_t)((int8_t)a * (int8_t)b); emu_write_op(&e, x, &x->operands[0], rip, ci->size, r); e.flags = 0; did = 1; }
            }
        } else if (id == X86_INS_INC || id == X86_INS_DEC || id == X86_INS_NEG || id == X86_INS_NOT) {
            if (x && x->op_count >= 1 && emu_read_op(&e, x, &x->operands[0], rip, ci->size, &a)) {
                unsigned bits = width * 8; uint64_t mask = bits == 64 ? ~0ull : ((1ull << bits) - 1);
                if (id == X86_INS_INC) { r = (a + 1) & mask; emu_set_add_flags(&e, a, 1, r, bits, 0); }
                else if (id == X86_INS_DEC) { r = (a - 1) & mask; emu_set_add_flags(&e, a, 1, r, bits, 1); }
                else if (id == X86_INS_NEG) { r = (0 - a) & mask; emu_set_add_flags(&e, 0, a, r, bits, 1); }
                else { r = (~a) & mask; emu_set_logic_flags(&e, r, bits); }
                emu_write_op(&e, x, &x->operands[0], rip, ci->size, r); did = 1;
            }
        } else if (id == X86_INS_PUSH) {
            if (x && x->op_count >= 1 && emu_read_op(&e, x, &x->operands[0], rip, ci->size, &a)) {
                e.r[ER_RSP] -= 8;
                uint64_t nv = a & (x->operands[0].size == 4 ? 0xffffffffu : ~0ull);
                if (emu_mem_write(&e, e.r[ER_RSP], &nv, 8)) did = 1;
            }
        } else if (id == X86_INS_POP) {
            if (x && x->op_count >= 1) {
                uint64_t v = 0;
                if (emu_mem_read(&e, e.r[ER_RSP], &v, 8)) {
                    e.r[ER_RSP] += 8;
                    if (emu_write_op(&e, x, &x->operands[0], rip, ci->size, v)) did = 1;
                }
            }
        } else if (id == X86_INS_CALL) {
            e.r[ER_RSP] -= 8;
            if (emu_mem_write(&e, e.r[ER_RSP], &next, 8)) {
                if (x && x->op_count >= 1) { emu_read_op(&e, x, &x->operands[0], rip, ci->size, &a); next = a; did = 1; }
            }
        } else if (id == X86_INS_RET) {
            uint64_t ret = 0;
            if (emu_mem_read(&e, e.r[ER_RSP], &ret, 8)) {
                e.r[ER_RSP] += 8;
                if (ret == sentinel) { did = 1; last_rax = e.r[ER_RAX]; next = ret; }
                else { next = ret; did = 1; }
            }
        } else if (id == X86_INS_JMP) {
            if (x && x->op_count >= 1 && emu_read_op(&e, x, &x->operands[0], rip, ci->size, &a)) { next = a; did = 1; }
        } else if (id >= X86_INS_JA && id <= X86_INS_JLE) {
            if (emu_jcc(id, e.flags) && x && x->op_count >= 1)
                emu_read_op(&e, x, &x->operands[0], rip, ci->size, &a), next = a;
            did = 1;
        } else if (id == X86_INS_LEAVE) {
            e.r[ER_RSP] = e.r[ER_RBP];
            uint64_t v = 0;
            if (emu_mem_read(&e, e.r[ER_RSP], &v, 8)) { e.r[ER_RSP] += 8; e.r[ER_RBP] = v; }
            did = 1;
        } else if (id == X86_INS_CDQ) {
            e.r[ER_RDX] = ((int32_t)e.r[ER_RAX] < 0) ? 0xffffffffu : 0; did = 1;
        } else if (id == X86_INS_CQO) {
            e.r[ER_RDX] = ((int64_t)e.r[ER_RAX] < 0) ? ~0ull : 0; did = 1;
        }
        if (!did) {
            stop_code = e.fault ? 3 : 2;
            reason = e.fault ? e.fault_reason : "unsupported_instruction";
            if (trace_n < 256) {
                if (trace_n) buf_ch(&trace, ',');
                buf_ch(&trace, '{'); int tf = 1;
                buf_dec_field(&trace, "step", steps + 1, &tf);
                buf_hex_field(&trace, "va", rip, &tf);
                buf_key(&trace, "mnemonic", &tf); buf_json_cstr(&trace, ci->mnemonic, strlen(ci->mnemonic));
                buf_ch(&trace, '}');
                trace_n++;
            }
            rip = next; steps++;
            cs_free(insn, cnt);
            break;
        }
        if (trace_n < 256) {
            if (trace_n) buf_ch(&trace, ',');
            buf_ch(&trace, '{'); int tf = 1;
            buf_dec_field(&trace, "step", steps + 1, &tf);
            buf_hex_field(&trace, "va", rip, &tf);
            buf_key(&trace, "mnemonic", &tf); buf_json_cstr(&trace, ci->mnemonic, strlen(ci->mnemonic));
            buf_hex_field(&trace, "rax", e.r[ER_RAX], &tf);
            buf_hex_field(&trace, "rsp", e.r[ER_RSP], &tf);
            buf_ch(&trace, '}');
            trace_n++;
        }
        cs_free(insn, cnt);
        steps++;
        rip = next;
        if (id == X86_INS_RET && rip == sentinel) { stop_code = 0; reason = "complete"; last_rax = e.r[ER_RAX]; break; }
        if (e.fault) { stop_code = 3; reason = e.fault_reason; break; }
        if (steps >= max_steps) { stop_code = 1; reason = "step_limit"; break; }
    }
    if (stop_code == 0) last_rax = e.r[ER_RAX];
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_hex_field(out, "start_va", start_va, &f);
    buf_dec_field(out, "steps", steps, &f);
    buf_bool_field(out, "completed", stop_code == 0, &f);
    buf_key(out, "stop_reason", &f); buf_json_cstr(out, reason, strlen(reason));
    buf_hex_field(out, "return_value", last_rax, &f);
    buf_hex_field(out, "rip", rip, &f);
    buf_hex_field(out, "rsp", e.r[ER_RSP], &f);
    buf_key(out, "registers", &f); buf_ch(out, '{');
    int rf = 1;
    static const char *rn[16] = { "rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi","r8","r9","r10","r11","r12","r13","r14","r15" };
    for (int i = 0; i < 16; ++i) buf_hex_field(out, rn[i], e.r[i], &rf);
    buf_ch(out, '}');
    buf_lit(out, ",\"trace\":[");
    if (trace.data && trace.len) buf_put(out, trace.data, trace.len);
    buf_ch(out, ']');
    buf_ch(out, '}');
    free(trace.data);
    cs_close(&h);
    free(e.stack);
    return AN_OK;
}
