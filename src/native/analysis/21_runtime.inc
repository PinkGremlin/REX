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
#define EMU_MAX_WRITES 128
#define EMU_MAX_CALLS 96
#define EMU_MAX_ASSUMPTIONS 128
#define EMU_MAX_CALL_ARGS 8
#define EMU_MAX_IMPORTS 4096
#define EMU_MAX_DYNAMIC_IMPORTS 128
#define EMU_MAX_ARGS 16
#define EMU_CALL_STR_CAP 4096
#define EMU_MAX_PARTIAL 16
#define EMU_STACK_SIZE 65536u
#define EMU_PE_STACK_SIZE (256u * 1024u)
#define EMU_HEAP_SIZE (1024u * 1024u)
#define EMU_SYNTH_SIZE (128u * 1024u)
#define EMU_TEB_OFF 0x0000u
#define EMU_PEB_OFF 0x1000u
#define EMU_PARAMS_OFF 0x2000u
#define EMU_LDR_OFF 0x3000u
#define EMU_GLOBALS_OFF 0x3800u
#define EMU_STR_OFF 0x4000u
#define EMU_DYN_NAME_CAP 8192u

enum { ER_RAX, ER_RCX, ER_RDX, ER_RBX, ER_RSP, ER_RBP, ER_RSI, ER_RDI,
       ER_R8, ER_R9, ER_R10, ER_R11, ER_R12, ER_R13, ER_R14, ER_R15 };

typedef struct {
    uint64_t slot;
    uint64_t stub;
    const uint8_t *name;
    size_t name_len;
    const uint8_t *lib;
    size_t lib_len;
} EmuImport;

typedef struct {
    uint64_t step;
    uint64_t address;
    uint32_t size;
    uint64_t value;
    char reason[40];
} EmuMemWrite;

typedef struct {
    uint64_t value;
    uint16_t soff;
    uint8_t slen;
    uint8_t skind; /* 0 none, 1 ascii, 2 utf16 */
} EmuCallArg;

typedef struct {
    uint64_t step;
    uint64_t site;
    uint64_t stub;
    const uint8_t *name;
    size_t name_len;
    const uint8_t *lib;
    size_t lib_len;
    EmuCallArg args[EMU_MAX_CALL_ARGS];
    uint8_t nargs;
    uint64_t ret;
    uint8_t known;
} EmuCall;

typedef struct {
    uint64_t step;
    const char *kind;
    const uint8_t *api;
    size_t api_len;
    uint64_t value;
    char detail[96];
} EmuAssumption;

typedef struct {
    uint64_t r[16];
    uint64_t xmm[16][2];
    uint64_t flags; /* bit0 ZF, bit1 SF, bit2 CF, bit3 OF */
    uint64_t gs_base;
    uint64_t fs_base;
    uint64_t stack_base;
    size_t stack_size;
    uint8_t *stack;
    uint64_t heap_base;
    size_t heap_size;
    uint8_t *heap;
    size_t heap_used;
    uint64_t synth_base;
    size_t synth_size;
    uint8_t *synth;
    uint64_t teb_base;
    uint64_t peb_base;
    uint64_t params_base;
    uint64_t ldr_base;
    uint64_t globals_base;
    size_t synth_str_cur;
    uint64_t image_base;
    uint64_t image_path_w;
    uint64_t image_path_a;
    size_t image_path_wchars;
    size_t image_path_chars;
    uint64_t cmdline_w;
    uint64_t cmdline_a;
    size_t cmdline_wchars;
    size_t cmdline_chars;
    int is_pe;
    uint64_t stub_base;
    EmuImport *imports;
    size_t nimports;
    size_t nstatic;
    size_t imp_cap;
    char *dyn_names;
    size_t dyn_used;
    size_t dyn_cap;
    uint64_t next_handle;
    uint64_t last_site;
    uint64_t step;
    uint64_t call_depth;
    int stop_requested;
    int unknown_imports;
    int fault;
    char fault_reason[64];
    EmuMemWrite writes[EMU_MAX_WRITES];
    size_t nwrites;
    size_t nwrites_total;
    int writes_truncated;
    EmuCall calls[EMU_MAX_CALLS];
    size_t ncalls;
    size_t ncalls_total;
    int calls_truncated;
    EmuAssumption assumptions[EMU_MAX_ASSUMPTIONS];
    size_t nassumptions;
    size_t nassumptions_total;
    int assumptions_truncated;
    char call_strs[EMU_CALL_STR_CAP];
    size_t call_str_used;
    char partial_reasons[EMU_MAX_PARTIAL][48];
    int npartial;
    uint8_t *cow_pages[128];
    uint64_t cow_va[128];
    int ncow;
} Emu;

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

static int emu_reg_xmm_idx(unsigned reg)
{
    if (reg >= X86_REG_XMM0 && reg <= X86_REG_XMM15)
        return (int)(reg - X86_REG_XMM0);
    return -1;
}

static int emu_region_contains(uint64_t base, size_t size, uint64_t addr, size_t n)
{
    uint64_t span = (uint64_t)size;
    return size && addr >= base && addr - base < span
        && (uint64_t)n <= span - (addr - base);
}

static int emu_import_slot_lookup(Emu *e, uint64_t addr, size_t *idx_out)
{
    if (!e->is_pe || !e->nstatic || !e->imports)
        return 0;
    if (addr < e->imports[0].slot)
        return 0;
    size_t lo = 0, hi = e->nstatic;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (e->imports[mid].slot <= addr) lo = mid + 1; else hi = mid;
    }
    if (lo == 0) return 0;
    size_t i = lo - 1;
    uint64_t slot = e->imports[i].slot;
    if (addr >= slot && addr - slot < 8) {
        if (idx_out) *idx_out = i;
        return 1;
    }
    return 0;
}

static int emu_import_slot_byte(Emu *e, uint64_t addr, uint8_t *out)
{
    size_t idx = 0;
    if (!emu_import_slot_lookup(e, addr, &idx))
        return 0;
    uint64_t slot = e->imports[idx].slot;
    uint64_t stub = e->imports[idx].stub;
    *out = (uint8_t)((stub >> (8 * (addr - slot))) & 0xffu);
    return 1;
}

static int emu_import_stub_lookup(Emu *e, uint64_t addr, size_t *idx_out)
{
    if (!e->is_pe || !e->imports || addr < e->stub_base)
        return 0;
    uint64_t rel = addr - e->stub_base;
    if (rel & 15)
        return 0;
    uint64_t idx = rel / 16;
    if (idx >= e->nimports)
        return 0;
    if (e->imports[idx].stub != addr)
        return 0;
    if (idx_out) *idx_out = (size_t)idx;
    return 1;
}

static void emu_record_write(Emu *e, uint64_t addr, const uint8_t *src, size_t n,
                             const char *reason);

static int emu_pe_va_writable(const Emu *e, uint64_t addr, size_t n)
{
    if (!e->is_pe || !G.map || G.size < 64) return 0;
    uint32_t peoff = rex_rd32(G.map + 60);
    if (peoff > G.size || G.size - peoff < 24) return 0;
    const uint8_t *pe = G.map + peoff;
    if (memcmp(pe, "PE\0\0", 4) != 0) return 0;
    uint16_t nsecs = rex_rd16(pe + 6);
    uint16_t optsz = rex_rd16(pe + 20);
    uint64_t optoff = (uint64_t)peoff + 24;
    if (optoff > G.size || optsz > G.size - optoff || optsz < 96
        || nsecs == 0 || nsecs > 512)
        return 0;
    uint16_t magic = rex_rd16(G.map + optoff);
    int pe64 = magic == 0x20b;
    uint32_t opt_hdr = pe64 ? 112u : 96u;
    if (optsz < opt_hdr) return 0;
    uint64_t image_base = pe64 ? rex_rd64(G.map + optoff + 24)
                               : rex_rd32(G.map + optoff + 28);
    uint64_t secoff = optoff + optsz;
    if (secoff > G.size || (uint64_t)nsecs * 40 > G.size - secoff) return 0;
    for (uint16_t i = 0; i < nsecs; ++i) {
        const uint8_t *sh = G.map + secoff + (uint64_t)i * 40;
        uint32_t vsize = rex_rd32(sh + 8), va = rex_rd32(sh + 12);
        uint32_t rawsz = rex_rd32(sh + 16), chars = rex_rd32(sh + 36);
        if (!(chars & 0x80000000u)) continue;
        uint64_t span = rawsz > vsize ? rawsz : vsize;
        if (!span) continue;
        uint64_t base = image_base + va;
        if (base < image_base || span > UINT64_MAX - base) continue;
        if (addr >= base && addr - base < span
            && (uint64_t)n <= span - (addr - base))
            return 1;
    }
    return 0;
}

static uint8_t *emu_cow_page(Emu *e, uint64_t page_va, int create)
{
    for (int i = 0; i < e->ncow; ++i)
        if (e->cow_va[i] == page_va) return e->cow_pages[i];
    if (!create || e->ncow >= 128) return NULL;
    uint8_t *p = calloc(1, 4096);
    if (!p) return NULL;
    for (size_t i = 0; i < 4096; ++i) {
        uint64_t off = 0, span = 0;
        int rc = lookup_va_kind(page_va + i, &off, &span);
        if (rc == AN_OK && off < G.size) p[i] = G.map[off];
    }
    e->cow_pages[e->ncow] = p;
    e->cow_va[e->ncow] = page_va;
    e->ncow++;
    return p;
}

static int emu_cow_read_byte(Emu *e, uint64_t addr, uint8_t *out)
{
    if (e->ncow == 0) return 0;
    uint64_t page = addr & ~4095ull;
    for (int i = 0; i < e->ncow; ++i) {
        if (e->cow_va[i] == page) {
            *out = e->cow_pages[i][addr & 4095u];
            return 1;
        }
    }
    return 0;
}

static int emu_cow_write(Emu *e, uint64_t addr, const uint8_t *src, size_t n,
                         const char *reason)
{
    size_t done = 0;
    while (done < n) {
        uint64_t a = addr + done;
        uint64_t page = a & ~4095ull;
        size_t chunk = 4096u - (size_t)(a & 4095u);
        if (chunk > n - done) chunk = n - done;
        uint8_t *p = emu_cow_page(e, page, 1);
        if (!p) {
            e->fault = 1;
            snprintf(e->fault_reason, sizeof e->fault_reason, "image_overlay_limit");
            return 0;
        }
        memcpy(p + (a & 4095u), src + done, chunk);
        done += chunk;
    }
    emu_record_write(e, addr, src, n, reason ? reason : "image");
    return 1;
}

static int emu_read_byte_silent(Emu *e, uint64_t addr, uint8_t *out)
{
    if (emu_region_contains(e->stack_base, e->stack_size, addr, 1)) {
        *out = e->stack[addr - e->stack_base];
        return 1;
    }
    if (e->heap && emu_region_contains(e->heap_base, e->heap_size, addr, 1)) {
        *out = e->heap[addr - e->heap_base];
        return 1;
    }
    if (e->synth && emu_region_contains(e->synth_base, e->synth_size, addr, 1)) {
        *out = e->synth[addr - e->synth_base];
        return 1;
    }
    if (e->is_pe && emu_import_slot_byte(e, addr, out))
        return 1;
    if (emu_cow_read_byte(e, addr, out))
        return 1;
    uint64_t off = 0, span = 0;
    int rc = lookup_va_kind(addr, &off, &span);
    if (rc == AN_OK && off < G.size) {
        *out = G.map[off];
        return 1;
    }
    if (rc == AN_ERR_ZERO_FILL) {
        *out = 0;
        return 1;
    }
    return 0;
}

static int emu_mem_read(Emu *e, uint64_t addr, void *dst, size_t n)
{
    uint8_t *out = dst;
    if (n == 0) return 1;
    if (emu_region_contains(e->stack_base, e->stack_size, addr, n)) {
        memcpy(out, e->stack + (addr - e->stack_base), n);
        return 1;
    }
    if (e->heap && emu_region_contains(e->heap_base, e->heap_size, addr, n)) {
        memcpy(out, e->heap + (addr - e->heap_base), n);
        return 1;
    }
    if (e->synth && emu_region_contains(e->synth_base, e->synth_size, addr, n)) {
        memcpy(out, e->synth + (addr - e->synth_base), n);
        return 1;
    }
    for (size_t i = 0; i < n; ++i) {
        uint64_t a = addr + i;
        uint8_t b = 0;
        if (emu_region_contains(e->stack_base, e->stack_size, a, 1)) {
            out[i] = e->stack[a - e->stack_base];
            continue;
        }
        if (e->heap && emu_region_contains(e->heap_base, e->heap_size, a, 1)) {
            out[i] = e->heap[a - e->heap_base];
            continue;
        }
        if (e->synth && emu_region_contains(e->synth_base, e->synth_size, a, 1)) {
            out[i] = e->synth[a - e->synth_base];
            continue;
        }
        if (e->is_pe && emu_import_slot_byte(e, a, &b)) {
            out[i] = b;
            continue;
        }
        if (emu_cow_read_byte(e, a, &b)) {
            out[i] = b;
            continue;
        }
        uint64_t off = 0, span = 0;
        int rc = lookup_va_kind(a, &off, &span);
        if (rc == AN_OK && off < G.size) {
            out[i] = G.map[off];
            continue;
        }
        if (rc == AN_ERR_ZERO_FILL) {
            out[i] = 0;
            continue;
        }
        e->fault = 1;
        snprintf(e->fault_reason, sizeof e->fault_reason, "unmapped_read");
        return 0;
    }
    return 1;
}

static void emu_record_write(Emu *e, uint64_t addr, const uint8_t *src, size_t n,
                             const char *reason)
{
    e->nwrites_total++;
    if (e->nwrites >= EMU_MAX_WRITES) {
        e->writes_truncated = 1;
        return;
    }
    EmuMemWrite *w = &e->writes[e->nwrites++];
    memset(w, 0, sizeof *w);
    w->step = e->step ? e->step : 1;
    w->address = addr;
    w->size = n > 16 ? 16 : (uint32_t)n;
    uint64_t v = 0;
    size_t copy = n > 8 ? 8 : n;
    memcpy(&v, src, copy);
    w->value = v;
    snprintf(w->reason, sizeof w->reason, "%s", reason ? reason : "write");
}

static int emu_mem_write(Emu *e, uint64_t addr, const void *src, size_t n,
                         const char *reason)
{
    const uint8_t *in = src;
    if (n == 0) return 1;
    const char *r = reason;
    if (emu_region_contains(e->stack_base, e->stack_size, addr, n)) {
        memcpy(e->stack + (addr - e->stack_base), in, n);
        if (!r) r = "stack";
    } else if (e->heap && emu_region_contains(e->heap_base, e->heap_size, addr, n)) {
        memcpy(e->heap + (addr - e->heap_base), in, n);
        if (!r) r = "heap";
    } else if (e->synth && emu_region_contains(e->synth_base, e->synth_size, addr, n)) {
        memcpy(e->synth + (addr - e->synth_base), in, n);
        if (!r) r = "synthetic";
    } else if (e->is_pe && emu_pe_va_writable(e, addr, n)) {
        return emu_cow_write(e, addr, in, n, r);
    } else {
        uint64_t off = 0, span = 0;
        int rc = lookup_va_kind(addr, &off, &span);
        e->fault = 1;
        if (rc == AN_OK || rc == AN_ERR_ZERO_FILL)
            snprintf(e->fault_reason, sizeof e->fault_reason, "write_to_readonly");
        else
            snprintf(e->fault_reason, sizeof e->fault_reason, "write_unmapped");
        return 0;
    }
    emu_record_write(e, addr, in, n, r);
    return 1;
}

static int emu_parse_u64_token(const char *s, size_t n, uint64_t *out)
{
    size_t i = 0, end = n;
    while (i < end && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++;
    while (end > i && (s[end - 1] == ' ' || s[end - 1] == '\t'
                       || s[end - 1] == '\r' || s[end - 1] == '\n')) end--;
    if (i >= end) return 0;
    int neg = 0;
    if (s[i] == '-' || s[i] == '+') { neg = s[i] == '-'; i++; }
    if (i >= end) return 0;
    unsigned base = 10;
    if (end - i > 2 && s[i] == '0' && (s[i + 1] == 'x' || s[i + 1] == 'X')) {
        base = 16;
        i += 2;
    }
    if (i >= end) return 0;
    uint64_t v = 0;
    for (; i < end; ++i) {
        unsigned d;
        char c = s[i];
        if (c >= '0' && c <= '9') d = (unsigned)(c - '0');
        else if (base == 16 && c >= 'a' && c <= 'f') d = (unsigned)(c - 'a' + 10);
        else if (base == 16 && c >= 'A' && c <= 'F') d = (unsigned)(c - 'A' + 10);
        else return 0;
        if (d >= base) return 0;
        if (v > (UINT64_MAX - d) / base) return 0;
        v = v * base + d;
    }
    if (neg) {
        if (v > 0x8000000000000000ull) return 0;
        v = (uint64_t)(0 - v);
    }
    *out = v;
    return 1;
}

static int emu_parse_args(const uint8_t *argstr, size_t arg_len, uint64_t *vals,
                          int max_args, int *out_n)
{
    *out_n = 0;
    if (!argstr || arg_len == 0) return 1;
    if (arg_len > 4095) return 0;
    char buf[4096];
    memcpy(buf, argstr, arg_len);
    buf[arg_len] = 0;
    const char *p = buf;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (!*p) return 1;
    for (;;) {
        if (*out_n >= max_args) return 0;
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        uint64_t v = 0;
        if (!emu_parse_u64_token(p, len, &v)) return 0;
        vals[(*out_n)++] = v;
        if (!comma) break;
        p = comma + 1;
    }
    return 1;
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

static int emu_ea(Emu *e, const cs_x86 *x, const cs_x86_op *op, uint64_t insn_va,
                  size_t insn_len, uint64_t *out)
{
    uint64_t addr = (uint64_t)op->mem.disp;
    int bidx = emu_reg_idx(op->mem.base);
    if (op->mem.base == X86_REG_RIP) addr += insn_va + insn_len;
    else if (bidx >= 0) addr += e->r[bidx];
    int iidx = emu_reg_idx(op->mem.index);
    if (iidx >= 0) addr += e->r[iidx] * (uint64_t)op->mem.scale;
    if (op->mem.segment == X86_REG_GS) addr += e->gs_base;
    else if (op->mem.segment == X86_REG_FS) addr += e->fs_base;
    *out = addr;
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
        return emu_mem_write(e, addr, &v, n, NULL);
    }
    return 0;
}

static int emu_read_vec(Emu *e, const cs_x86 *x, const cs_x86_op *op,
                        uint64_t insn_va, size_t insn_len, uint8_t *out, size_t n)
{
    if (n > 16) return 0;
    memset(out, 0, n);
    if (op->type == X86_OP_REG) {
        int xi = emu_reg_xmm_idx(op->reg);
        if (xi >= 0) {
            memcpy(out, e->xmm[xi], n);
            return 1;
        }
        uint64_t v = 0;
        if (!emu_read_op(e, x, op, insn_va, insn_len, &v)) return 0;
        size_t c = n < 8 ? n : 8;
        memcpy(out, &v, c);
        return 1;
    }
    if (op->type == X86_OP_MEM) {
        uint64_t addr = 0;
        emu_ea(e, x, op, insn_va, insn_len, &addr);
        return emu_mem_read(e, addr, out, n);
    }
    if (op->type == X86_OP_IMM) {
        uint64_t v = (uint64_t)op->imm;
        size_t c = n < 8 ? n : 8;
        memcpy(out, &v, c);
        return 1;
    }
    return 0;
}

static int emu_write_vec(Emu *e, const cs_x86 *x, const cs_x86_op *op,
                         uint64_t insn_va, size_t insn_len, const uint8_t *src,
                         size_t n)
{
    if (n > 16) return 0;
    if (op->type == X86_OP_REG) {
        int xi = emu_reg_xmm_idx(op->reg);
        if (xi >= 0) {
            memset(e->xmm[xi], 0, 16);
            memcpy(e->xmm[xi], src, n);
            return 1;
        }
        uint64_t v = 0;
        size_t c = n < 8 ? n : 8;
        memcpy(&v, src, c);
        return emu_write_op(e, x, op, insn_va, insn_len, v);
    }
    if (op->type == X86_OP_MEM) {
        uint64_t addr = 0;
        emu_ea(e, x, op, insn_va, insn_len, &addr);
        return emu_mem_write(e, addr, src, n, NULL);
    }
    return 0;
}

static void emu_set_logic_flags(Emu *e, uint64_t r, unsigned bits)
{
    uint64_t mask = bits == 64 ? ~0ull : ((1ull << bits) - 1);
    uint64_t sign = 1ull << (bits - 1);
    r &= mask;
    int pf = (__builtin_parity((unsigned)(r & 0xff)) == 0);
    e->flags = (r == 0 ? 1 : 0) | ((r & sign) ? 2 : 0) | (pf ? 16 : 0);
}

static void emu_set_add_flags(Emu *e, uint64_t a, uint64_t b, uint64_t r,
                              unsigned bits, int sub, unsigned carry_in)
{
    uint64_t mask = bits == 64 ? ~0ull : ((1ull << bits) - 1);
    a &= mask; b &= mask; r &= mask;
    uint64_t sign = 1ull << (bits - 1);
    int sa = (a & sign) != 0;
    int cf = 0, of = 0;
    if (!sub) {
        __uint128_t sum = (__uint128_t)a + b + carry_in;
        cf = sum > mask;
        __int128 sa2 = (__int128)((int64_t)((a << (64 - bits)) >> (64 - bits)));
        __int128 sb2 = (__int128)((int64_t)((b << (64 - bits)) >> (64 - bits)));
        __int128 sr2 = sa2 + sb2 + (int)carry_in;
        __int128 lo = -((__int128)1 << (bits - 1));
        __int128 hi = (((__int128)1 << (bits - 1)) - 1);
        of = sr2 < lo || sr2 > hi;
    } else {
        __uint128_t subtr = (__uint128_t)b + carry_in;
        cf = (__uint128_t)a < subtr;
        __int128 sa2 = (__int128)((int64_t)((a << (64 - bits)) >> (64 - bits)));
        __int128 sb2 = (__int128)((int64_t)((b << (64 - bits)) >> (64 - bits)));
        __int128 sr2 = sa2 - sb2 - (int)carry_in;
        __int128 lo = -((__int128)1 << (bits - 1));
        __int128 hi = (((__int128)1 << (bits - 1)) - 1);
        of = sr2 < lo || sr2 > hi;
    }
    int sr = (r & sign) != 0;
    int pf = (__builtin_parity((unsigned)(r & 0xff)) == 0);
    e->flags = (r == 0 ? 1 : 0) | (sr ? 2 : 0) | (cf ? 4 : 0)
             | (of ? 8 : 0) | (pf ? 16 : 0);
    (void)sa;
}

static int emu_cond_eval(int id, uint64_t flags)
{
    int zf = flags & 1, sf = (flags & 2) != 0, cf = (flags & 4) != 0, of = (flags & 8) != 0;
    switch (id) {
    case X86_INS_JE: case X86_INS_SETE: return zf;
    case X86_INS_JNE: case X86_INS_SETNE: return !zf;
    case X86_INS_JL: case X86_INS_SETL: return sf != of;
    case X86_INS_JGE: case X86_INS_SETGE: return sf == of;
    case X86_INS_JLE: case X86_INS_SETLE: return zf || sf != of;
    case X86_INS_JG: case X86_INS_SETG: return !zf && sf == of;
    case X86_INS_JB: case X86_INS_SETB: return cf;
    case X86_INS_JAE: case X86_INS_SETAE: return !cf;
    case X86_INS_JBE: case X86_INS_SETBE: return cf || zf;
    case X86_INS_JA: case X86_INS_SETA: return !cf && !zf;
    case X86_INS_JNO: case X86_INS_SETNO: return !of;
    case X86_INS_JP: case X86_INS_SETP: return (flags & 16) != 0;
    case X86_INS_JNP: case X86_INS_SETNP: return (flags & 16) == 0;
    default: return 0;
    }
}

static int emu_is_jcc(int id)
{
    switch (id) {
    case X86_INS_JE: case X86_INS_JNE: case X86_INS_JL: case X86_INS_JGE:
    case X86_INS_JLE: case X86_INS_JG: case X86_INS_JB: case X86_INS_JAE:
    case X86_INS_JBE: case X86_INS_JA: case X86_INS_JS: case X86_INS_JNS:
    case X86_INS_JO: case X86_INS_JNO: case X86_INS_JP: case X86_INS_JNP:
    case X86_INS_JECXZ: case X86_INS_JRCXZ:
        return 1;
    default:
        return 0;
    }
}

static int emu_is_setcc(int id)
{
    return id == X86_INS_SETE || id == X86_INS_SETNE || id == X86_INS_SETL
        || id == X86_INS_SETGE || id == X86_INS_SETLE || id == X86_INS_SETG
        || id == X86_INS_SETB || id == X86_INS_SETAE || id == X86_INS_SETBE
        || id == X86_INS_SETA || id == X86_INS_SETS || id == X86_INS_SETNS
        || id == X86_INS_SETO || id == X86_INS_SETNO
        || id == X86_INS_SETP || id == X86_INS_SETNP;
}

/* --- Synthetic PE runtime ------------------------------------------------- */

static void emu_synth_put(Emu *e, size_t off, const void *src, size_t n)
{
    if (off > e->synth_size || n > e->synth_size - off) return;
    memcpy(e->synth + off, src, n);
}

static void emu_synth_put64(Emu *e, size_t off, uint64_t v)
{
    emu_synth_put(e, off, &v, 8);
}

static void emu_synth_put32(Emu *e, size_t off, uint32_t v)
{
    emu_synth_put(e, off, &v, 4);
}

static void emu_synth_put16(Emu *e, size_t off, uint16_t v)
{
    emu_synth_put(e, off, &v, 2);
}

static void emu_synth_put8(Emu *e, size_t off, uint8_t v)
{
    emu_synth_put(e, off, &v, 1);
}

static uint64_t emu_synth_wstr(Emu *e, const char *s, size_t n,
                               size_t *wchars_out)
{
    size_t off = (e->synth_str_cur + 1) & ~1ull;
    if (off < EMU_STR_OFF) off = EMU_STR_OFF;
    if (n > 2048) n = 2048;
    size_t need = (n + 1) * 2;
    if (off > e->synth_size || need > e->synth_size - off)
        return 0;
    for (size_t i = 0; i < n; ++i) {
        uint16_t c = (uint8_t)s[i];
        memcpy(e->synth + off + i * 2, &c, 2);
    }
    uint16_t z = 0;
    memcpy(e->synth + off + n * 2, &z, 2);
    e->synth_str_cur = off + need;
    if (wchars_out) *wchars_out = n;
    return e->synth_base + off;
}

static uint64_t emu_synth_astr(Emu *e, const char *s, size_t n,
                               size_t *chars_out)
{
    size_t off = e->synth_str_cur;
    if (off < EMU_STR_OFF) off = EMU_STR_OFF;
    if (n > 2048) n = 2048;
    size_t need = n + 1;
    if (off > e->synth_size || need > e->synth_size - off)
        return 0;
    memcpy(e->synth + off, s, n);
    e->synth[off + n] = 0;
    e->synth_str_cur = off + need;
    if (chars_out) *chars_out = n;
    return e->synth_base + off;
}

static void emu_synth_ustr(Emu *e, size_t off, uint64_t addr, size_t bytes)
{
    if (bytes > 0xfffe) bytes = 0xfffe;
    emu_synth_put16(e, off, (uint16_t)bytes);
    emu_synth_put16(e, off + 2, (uint16_t)(bytes + 2));
    uint32_t pad = 0;
    emu_synth_put(e, off + 4, &pad, 4);
    emu_synth_put64(e, off + 8, addr);
}

static void emu_setup_synthetic(Emu *e)
{
    if (!e->is_pe || !e->synth) return;
    e->teb_base = e->synth_base + EMU_TEB_OFF;
    e->peb_base = e->synth_base + EMU_PEB_OFF;
    e->params_base = e->synth_base + EMU_PARAMS_OFF;
    e->ldr_base = e->synth_base + EMU_LDR_OFF;
    e->globals_base = e->synth_base + EMU_GLOBALS_OFF;
    e->synth_str_cur = EMU_STR_OFF;
    e->gs_base = e->teb_base;
    e->fs_base = e->teb_base;

    /* TEB: NT_TIB stack bounds, Self at 0x30, PEB at 0x60, LastError 0x68. */
    emu_synth_put64(e, EMU_TEB_OFF + 0x08, e->stack_base + e->stack_size);
    emu_synth_put64(e, EMU_TEB_OFF + 0x10, e->stack_base);
    emu_synth_put64(e, EMU_TEB_OFF + 0x30, e->teb_base);
    emu_synth_put64(e, EMU_TEB_OFF + 0x40, 0x100);
    emu_synth_put64(e, EMU_TEB_OFF + 0x48, 0x104);
    emu_synth_put64(e, EMU_TEB_OFF + 0x60, e->peb_base);
    emu_synth_put32(e, EMU_TEB_OFF + 0x68, 0);

    /* PEB: BeingDebugged=0, ImageBaseAddress, Ldr, ProcessParameters, heap. */
    emu_synth_put8(e, EMU_PEB_OFF + 0x02, 0);
    emu_synth_put64(e, EMU_PEB_OFF + 0x10, e->image_base);
    emu_synth_put64(e, EMU_PEB_OFF + 0x18, e->ldr_base);
    emu_synth_put64(e, EMU_PEB_OFF + 0x20, e->params_base);
    emu_synth_put64(e, EMU_PEB_OFF + 0x30, e->heap_base);
    emu_synth_put32(e, EMU_PEB_OFF + 0x118, 10);
    emu_synth_put32(e, EMU_PEB_OFF + 0x11c, 0);
    emu_synth_put16(e, EMU_PEB_OFF + 0x120, 19045);
    emu_synth_put16(e, EMU_PEB_OFF + 0x122, 0);
    emu_synth_put32(e, EMU_PEB_OFF + 0x124, 2);

    /* Minimal PEB_LDR_DATA with empty self-linked module lists. */
    emu_synth_put32(e, EMU_LDR_OFF + 0x00, 0x58);
    emu_synth_put8(e, EMU_LDR_OFF + 0x04, 1);
    for (size_t off = 0x10; off <= 0x30; off += 0x10) {
        emu_synth_put64(e, EMU_LDR_OFF + off, e->ldr_base + off);
        emu_synth_put64(e, EMU_LDR_OFF + off + 8, e->ldr_base + off);
    }

    /* ProcessParameters strings. */
    char pathbuf[512];
    size_t plen = G.path_len < sizeof pathbuf - 1 ? G.path_len : sizeof pathbuf - 1;
    if (plen) memcpy(pathbuf, G.path, plen);
    pathbuf[plen] = 0;
    if (!plen) { memcpy(pathbuf, "app.exe", 8); plen = 7; }
    char cmdbuf[560];
    int cl = snprintf(cmdbuf, sizeof cmdbuf, "\"%s\"", pathbuf);
    if (cl < 0) cl = 0;
    if ((size_t)cl >= sizeof cmdbuf) cl = (int)sizeof cmdbuf - 1;
    size_t wc = 0, wbytes = 0;
    e->image_path_w = emu_synth_wstr(e, pathbuf, plen, &wc);
    e->image_path_wchars = wc;
    e->cmdline_w = emu_synth_wstr(e, cmdbuf, (size_t)cl, &wc);
    e->cmdline_wchars = wc;
    size_t ac = 0;
    e->image_path_a = emu_synth_astr(e, pathbuf, plen, &ac);
    e->image_path_chars = ac;
    e->cmdline_a = emu_synth_astr(e, cmdbuf, (size_t)cl, &ac);
    e->cmdline_chars = ac;
    size_t curw = 0;
    uint64_t curdir = emu_synth_wstr(e, "C:\\", 3, &curw);
    (void)wbytes;

    emu_synth_put32(e, EMU_PARAMS_OFF + 0x00, 0x1000);
    emu_synth_put32(e, EMU_PARAMS_OFF + 0x04, 0x1000);
    emu_synth_put64(e, EMU_PARAMS_OFF + 0x20, 0x100);
    emu_synth_put64(e, EMU_PARAMS_OFF + 0x28, 0x100);
    emu_synth_put64(e, EMU_PARAMS_OFF + 0x30, 0x100);
    emu_synth_ustr(e, EMU_PARAMS_OFF + 0x38, curdir, curw * 2);
    emu_synth_ustr(e, EMU_PARAMS_OFF + 0x50, e->image_path_w,
                   e->image_path_wchars * 2);
    emu_synth_ustr(e, EMU_PARAMS_OFF + 0x60, e->image_path_w,
                   e->image_path_wchars * 2);
    emu_synth_ustr(e, EMU_PARAMS_OFF + 0x70, e->cmdline_w,
                   e->cmdline_wchars * 2);

    /* Small CRT globals. */
    emu_synth_put32(e, EMU_GLOBALS_OFF + 0x00, 1);
    emu_synth_put64(e, EMU_GLOBALS_OFF + 0x08, e->globals_base + 0x40);
    emu_synth_put32(e, EMU_GLOBALS_OFF + 0x10, 0);
    emu_synth_put32(e, EMU_GLOBALS_OFF + 0x14, 0);
    emu_synth_put64(e, EMU_GLOBALS_OFF + 0x40, e->image_path_a);
    emu_synth_put64(e, EMU_GLOBALS_OFF + 0x48, 0);
    emu_synth_put64(e, EMU_GLOBALS_OFF + 0x50, 0);
}

static uint64_t emu_heap_alloc(Emu *e, uint64_t size, int *limited)
{
    if (limited) *limited = 0;
    if (size == 0) size = 16;
    if (size > 0x8000000ull) size = 0x8000000ull;
    uint64_t start = ((uint64_t)e->heap_used + 15u) & ~15ull;
    if (start < (uint64_t)e->heap_used || start > (uint64_t)e->heap_size
        || size > (uint64_t)e->heap_size - start) {
        if (limited) *limited = 1;
        return 0;
    }
    uint64_t ptr = e->heap_base + start;
    memset(e->heap + start, 0, (size_t)size);
    e->heap_used = (size_t)(start + size);
    return ptr;
}

static int emu_read_cstr_quiet(Emu *e, uint64_t addr, char *buf, size_t max,
                               size_t *len_out)
{
    if (!addr || max == 0) return 0;
    for (size_t i = 0; i + 1 < max; ++i) {
        uint8_t b = 0;
        if (!emu_read_byte_silent(e, addr + i, &b)) return 0;
        if (b == 0) {
            buf[i] = 0;
            if (len_out) *len_out = i;
            return i > 0;
        }
        if (b < 0x20 || b > 0x7e) return 0;
        buf[i] = (char)b;
    }
    return 0;
}

static int emu_decode_ptr_string(Emu *e, uint64_t addr, int *kind_out,
                                 char *buf, size_t max, size_t *len_out)
{
    if (!addr || max < 2) return 0;
    char wbuf[80];
    size_t wlen = 0;
    int wide_ok = 1;
    for (size_t i = 0; i + 1 < sizeof wbuf && i < max; ++i) {
        uint8_t lo = 0, hi = 0;
        if (!emu_read_byte_silent(e, addr + i * 2, &lo)
            || !emu_read_byte_silent(e, addr + i * 2 + 1, &hi)) {
            wide_ok = 0;
            break;
        }
        if (hi != 0) { wide_ok = 0; break; }
        if (lo == 0) { wlen = i; break; }
        if (lo < 0x20 || lo > 0x7e) { wide_ok = 0; break; }
        wbuf[i] = (char)lo;
        if (i + 2 >= sizeof wbuf) { wide_ok = 0; break; }
    }
    char abuf[80];
    size_t alen = 0;
    int ascii_ok = 1;
    for (size_t i = 0; i + 1 < sizeof abuf && i < max; ++i) {
        uint8_t b = 0;
        if (!emu_read_byte_silent(e, addr + i, &b)) { ascii_ok = 0; break; }
        if (b == 0) { alen = i; break; }
        if (b < 0x20 || b > 0x7e) { ascii_ok = 0; break; }
        abuf[i] = (char)b;
        if (i + 2 >= sizeof abuf) { ascii_ok = 0; break; }
    }
    if (wide_ok && wlen > 0 && (wlen >= 2 || !ascii_ok || alen < 2)) {
        size_t n = wlen < max - 1 ? wlen : max - 1;
        memcpy(buf, wbuf, n);
        buf[n] = 0;
        if (len_out) *len_out = n;
        if (kind_out) *kind_out = 2;
        return 1;
    }
    if (ascii_ok && alen > 0) {
        size_t n = alen < max - 1 ? alen : max - 1;
        memcpy(buf, abuf, n);
        buf[n] = 0;
        if (len_out) *len_out = n;
        if (kind_out) *kind_out = 1;
        return 1;
    }
    return 0;
}

static int emu_import_compare(const void *a, const void *b)
{
    const EmuImport *x = a, *y = b;
    if (x->slot < y->slot) return -1;
    if (x->slot > y->slot) return 1;
    return 0;
}

static void emu_import_push(Emu *e, uint64_t slot, const uint8_t *name,
                            size_t name_len, const uint8_t *lib, size_t lib_len)
{
    if (!e->imports || e->nimports >= EMU_MAX_IMPORTS || !name || !name_len)
        return;
    EmuImport *im = &e->imports[e->nimports++];
    im->slot = slot;
    im->stub = 0;
    im->name = name;
    im->name_len = name_len;
    im->lib = lib ? lib : (const uint8_t *)"";
    im->lib_len = lib ? lib_len : 0;
}

static void emu_load_delay_imports(Emu *e)
{
    uint32_t drva = 0, dsz = 0;
    if (!pe_dir(PE_DIR_DELAY_IMPORT, &drva, &dsz) || !drva)
        return;
    for (uint32_t di = 0; di < 256; ++di) {
        uint64_t off = 0, avail = 0;
        if (!pe_rva_to_file(drva + di * 32, &off, &avail) || avail < 32)
            break;
        const uint8_t *d = G.map + off;
        uint32_t attrs = rex_rd32(d);
        uint32_t name_rva = rex_rd32(d + 4);
        uint32_t iat_rva = rex_rd32(d + 12);
        uint32_t int_rva = rex_rd32(d + 16);
        if (!attrs && !name_rva && !iat_rva && !int_rva
            && !rex_rd32(d + 8) && !rex_rd32(d + 20) && !rex_rd32(d + 24))
            break;
        if (!(attrs & 1)) {
            if (name_rva >= G.pe_image_base) name_rva -= (uint32_t)G.pe_image_base;
            if (iat_rva >= G.pe_image_base) iat_rva -= (uint32_t)G.pe_image_base;
            if (int_rva >= G.pe_image_base) int_rva -= (uint32_t)G.pe_image_base;
        }
        if (!iat_rva || !name_rva) continue;
        const uint8_t *dll = NULL;
        size_t dll_len = 0;
        if (!pe_cstr_rva(name_rva, &dll, &dll_len)) continue;
        uint32_t thunk_rva = int_rva ? int_rva : iat_rva;
        for (uint32_t ti = 0; ti < 4096; ++ti) {
            uint64_t toff = 0, tavail = 0;
            if (!pe_rva_to_file(thunk_rva + ti * 8, &toff, &tavail) || tavail < 8)
                break;
            uint64_t entry = rex_rd64(G.map + toff);
            if (!entry) break;
            if (entry & (1ull << 63)) continue;
            if ((uint32_t)entry > UINT32_MAX - 2) continue;
            uint64_t noff = 0, navail = 0;
            if (!pe_rva_to_file((uint32_t)entry + 2, &noff, &navail) || navail < 2)
                continue;
            const uint8_t *nm = NULL;
            size_t nl = 0;
            str_at(G.map, G.size, noff, &nm, &nl);
            if (!nm || !nl || nl > 1024) continue;
            emu_import_push(e, G.pe_image_base + iat_rva + (uint64_t)ti * 8,
                            nm, nl, dll, dll_len);
        }
    }
}

static int emu_build_imports(Emu *e)
{
    if (!e->is_pe) return 1;
    e->imp_cap = EMU_MAX_IMPORTS;
    e->imports = calloc(e->imp_cap, sizeof *e->imports);
    if (!e->imports) return 0;
    load_gots();
    size_t lim = G.ngots < EMU_MAX_IMPORTS ? G.ngots : EMU_MAX_IMPORTS;
    for (size_t i = 0; i < lim; ++i) {
        const GotRel *gr = &G.gots[i];
        if (!gr->got || !gr->name || !gr->name_len) continue;
        if (e->nimports >= EMU_MAX_IMPORTS) break;
        emu_import_push(e, gr->got, gr->name, gr->name_len,
                        gr->lib, gr->lib_len);
    }
    emu_load_delay_imports(e);
    e->nstatic = e->nimports;
    if (e->nstatic > 1)
        qsort(e->imports, e->nstatic, sizeof *e->imports, emu_import_compare);
    e->stub_base = 0x7ff300000000ull;
    for (size_t i = 0; i < e->nstatic; ++i)
        e->imports[i].stub = e->stub_base + (uint64_t)i * 16;
    e->dyn_cap = EMU_DYN_NAME_CAP;
    e->dyn_names = calloc(1, e->dyn_cap);
    if (!e->dyn_names) return 0;
    return 1;
}

static uint64_t emu_add_dynamic_import(Emu *e, const char *name, size_t len)
{
    if (!name || !len || len > 256) return 0;
    for (size_t i = 0; i < e->nimports; ++i) {
        if (e->imports[i].name_len == len
            && memcmp(e->imports[i].name, name, len) == 0)
            return e->imports[i].stub;
    }
    if (e->nimports >= EMU_MAX_IMPORTS || !e->dyn_names) return 0;
    size_t dyn_count = e->nimports - e->nstatic;
    if (dyn_count >= EMU_MAX_DYNAMIC_IMPORTS) return 0;
    if (e->dyn_used + len > e->dyn_cap) return 0;
    char *copy = e->dyn_names + e->dyn_used;
    memcpy(copy, name, len);
    e->dyn_used += len;
    EmuImport *im = &e->imports[e->nimports];
    im->slot = 0;
    im->stub = e->stub_base + (uint64_t)e->nimports * 16;
    im->name = (const uint8_t *)copy;
    im->name_len = len;
    im->lib = (const uint8_t *)"(dynamic)";
    im->lib_len = 9;
    e->nimports++;
    return im->stub;
}

/* --- Synthetic Win32/CRT API handling ------------------------------------- */

enum {
    AK_ZERO = 0,
    AK_ONE,
    AK_HANDLE,
    AK_IMAGEBASE,
    AK_STOP,
    AK_RECT_CLIENT,
    AK_RECT_WINDOW,
    AK_SETRECT,
    AK_BEGINPAINT,
    AK_MALLOC,
    AK_CALLOC,
    AK_REALLOC,
    AK_VALLOC,
    AK_MEMCPY,
    AK_MEMSET,
    AK_STRLEN,
    AK_WCSLEN,
    AK_GETPROC,
    AK_GETCMD_W,
    AK_GETCMD_A,
    AK_GETMODFN_W,
    AK_GETMODFN_A,
    AK_VPROTECT,
    AK_GETLASTERR,
    AK_SETLASTERR,
    AK_POINTER,
};

typedef struct {
    const char *name;
    uint8_t kind;
    uint8_t argc;
} EmuApiSpec;

static const EmuApiSpec emu_api_table[] = {
    { "CreateFontW", AK_HANDLE, 4 }, { "CreateFontA", AK_HANDLE, 4 },
    { "CreateFontIndirectW", AK_HANDLE, 4 }, { "CreateFontIndirectA", AK_HANDLE, 4 },
    { "RegisterClassExW", AK_HANDLE, 4 }, { "RegisterClassExA", AK_HANDLE, 4 },
    { "RegisterClassW", AK_HANDLE, 4 }, { "RegisterClassA", AK_HANDLE, 4 },
    { "CreateWindowExW", AK_HANDLE, 8 }, { "CreateWindowExA", AK_HANDLE, 8 },
    { "CreateWindowW", AK_HANDLE, 8 }, { "CreateWindowA", AK_HANDLE, 8 },
    { "LoadCursorW", AK_HANDLE, 2 }, { "LoadCursorA", AK_HANDLE, 2 },
    { "LoadIconW", AK_HANDLE, 2 }, { "LoadIconA", AK_HANDLE, 2 },
    { "LoadImageW", AK_HANDLE, 4 }, { "LoadImageA", AK_HANDLE, 4 },
    { "LoadBitmapW", AK_HANDLE, 2 }, { "LoadBitmapA", AK_HANDLE, 2 },
    { "GetDC", AK_HANDLE, 1 }, { "GetWindowDC", AK_HANDLE, 1 },
    { "BeginPaint", AK_BEGINPAINT, 2 },
    { "GetModuleHandleW", AK_IMAGEBASE, 1 }, { "GetModuleHandleA", AK_IMAGEBASE, 1 },
    { "LoadLibraryW", AK_HANDLE, 1 }, { "LoadLibraryA", AK_HANDLE, 1 },
    { "LoadLibraryExW", AK_HANDLE, 3 }, { "LoadLibraryExA", AK_HANDLE, 3 },
    { "FreeLibrary", AK_ONE, 1 },
    { "CreateSolidBrush", AK_HANDLE, 1 }, { "CreatePen", AK_HANDLE, 3 },
    { "CreateBrushIndirect", AK_HANDLE, 1 },
    { "CreateCompatibleDC", AK_HANDLE, 1 }, { "CreateCompatibleBitmap", AK_HANDLE, 3 },
    { "GetStockObject", AK_HANDLE, 1 }, { "SelectObject", AK_HANDLE, 2 },
    { "CreateIcon", AK_HANDLE, 4 }, { "CreateCursor", AK_HANDLE, 4 },
    { "RegisterWindowMessageW", AK_HANDLE, 1 }, { "RegisterWindowMessageA", AK_HANDLE, 1 },
    { "GlobalAlloc", AK_HANDLE, 2 }, { "LocalAlloc", AK_HANDLE, 2 },
    { "GetClientRect", AK_RECT_CLIENT, 2 },
    { "GetWindowRect", AK_RECT_WINDOW, 2 },
    { "FillRect", AK_ONE, 3 }, { "SetRect", AK_SETRECT, 5 },
    { "EndPaint", AK_ONE, 2 }, { "DeleteObject", AK_ONE, 1 },
    { "DeleteDC", AK_ONE, 1 }, { "ReleaseDC", AK_ONE, 2 },
    { "DefWindowProcW", AK_ZERO, 4 }, { "DefWindowProcA", AK_ZERO, 4 },
    { "MessageBoxW", AK_ONE, 4 }, { "MessageBoxA", AK_ONE, 4 },
    { "ShowWindow", AK_ONE, 2 }, { "UpdateWindow", AK_ONE, 1 },
    { "DestroyWindow", AK_ONE, 1 }, { "TranslateMessage", AK_ONE, 1 },
    { "DispatchMessageW", AK_ZERO, 1 }, { "DispatchMessageA", AK_ZERO, 1 },
    { "GetMessageW", AK_ZERO, 4 }, { "GetMessageA", AK_ZERO, 4 },
    { "PeekMessageW", AK_ZERO, 5 }, { "PeekMessageA", AK_ZERO, 5 },
    { "PostQuitMessage", AK_ZERO, 1 }, { "PostMessageW", AK_ONE, 4 },
    { "PostMessageA", AK_ONE, 4 }, { "SendMessageW", AK_ZERO, 4 },
    { "SendMessageA", AK_ZERO, 4 }, { "InvalidateRect", AK_ONE, 3 },
    { "ValidateRect", AK_ONE, 2 }, { "MoveWindow", AK_ONE, 6 },
    { "SetWindowTextW", AK_ONE, 2 }, { "SetWindowTextA", AK_ONE, 2 },
    { "DialogBoxParamW", AK_ONE, 5 }, { "DialogBoxParamA", AK_ONE, 5 },
    { "DialogBoxIndirectParamW", AK_ONE, 5 }, { "DialogBoxIndirectParamA", AK_ONE, 5 },
    { "EndDialog", AK_ONE, 2 }, { "LoadStringW", AK_ZERO, 4 },
    { "LoadStringA", AK_ZERO, 4 }, { "GetSysColor", AK_ZERO, 1 },
    { "ExitProcess", AK_STOP, 1 }, { "TerminateProcess", AK_STOP, 2 },
    { "exit", AK_STOP, 1 }, { "_exit", AK_STOP, 1 }, { "abort", AK_STOP, 1 },
    { "malloc", AK_MALLOC, 1 }, { "calloc", AK_CALLOC, 2 },
    { "realloc", AK_REALLOC, 2 }, { "free", AK_ZERO, 1 },
    { "HeapAlloc", AK_MALLOC, 3 }, { "HeapFree", AK_ONE, 3 },
    { "GetProcessHeap", AK_HANDLE, 0 }, { "VirtualAlloc", AK_VALLOC, 4 },
    { "VirtualFree", AK_ONE, 3 },
    { "memcpy", AK_MEMCPY, 3 }, { "memmove", AK_MEMCPY, 3 },
    { "memset", AK_MEMSET, 3 },
    { "strlen", AK_STRLEN, 1 }, { "wcslen", AK_WCSLEN, 1 },
    { "GetProcAddress", AK_GETPROC, 2 },
    { "GetCommandLineW", AK_GETCMD_W, 0 }, { "GetCommandLineA", AK_GETCMD_A, 0 },
    { "GetModuleFileNameW", AK_GETMODFN_W, 3 },
    { "GetModuleFileNameA", AK_GETMODFN_A, 3 },
    { "VirtualProtect", AK_VPROTECT, 4 }, { "VirtualQuery", AK_ZERO, 3 },
    { "GetLastError", AK_GETLASTERR, 0 }, { "SetLastError", AK_SETLASTERR, 1 },
    { "TlsGetValue", AK_ZERO, 1 }, { "TlsSetValue", AK_ONE, 2 },
    { "TlsAlloc", AK_ONE, 0 }, { "TlsFree", AK_ONE, 1 },
    { "InitializeCriticalSection", AK_ZERO, 1 }, { "EnterCriticalSection", AK_ZERO, 1 },
    { "LeaveCriticalSection", AK_ZERO, 1 }, { "DeleteCriticalSection", AK_ZERO, 1 },
    { "Sleep", AK_ZERO, 1 }, { "GetCurrentThreadId", AK_ONE, 0 },
    { "GetCurrentProcessId", AK_ONE, 0 }, { "GetStdHandle", AK_HANDLE, 1 },
    { "SetUnhandledExceptionFilter", AK_ZERO, 1 },
    { "_set_invalid_parameter_handler", AK_ZERO, 1 },
    { "__p___argc", AK_POINTER, 0 }, { "__p___argv", AK_POINTER, 0 },
    { "__p__environ", AK_POINTER, 0 }, { "__p__fmode", AK_POINTER, 0 },
    { "__p__commode", AK_POINTER, 0 }, { "__acrt_iob_func", AK_POINTER, 1 },
    { "_set_new_mode", AK_ZERO, 1 }, { "_configthreadlocale", AK_ZERO, 1 },
    { "__setusermatherr", AK_ZERO, 1 }, { "_set_app_type", AK_ZERO, 1 },
    { "__set_app_type", AK_ZERO, 1 }, { "_configure_narrow_argv", AK_ZERO, 1 },
    { "_initialize_narrow_environment", AK_ZERO, 0 },
    { "_initterm", AK_ZERO, 2 }, { "_initterm_e", AK_ZERO, 2 },
    { "_crt_atexit", AK_ZERO, 1 }, { "_cexit", AK_ZERO, 0 },
    { "signal", AK_ZERO, 2 }, { "__C_specific_handler", AK_ZERO, 4 },
    { "GetTickCount", AK_ONE, 0 }, { "GetTickCount64", AK_ONE, 0 },
    { "QueryPerformanceCounter", AK_ONE, 1 },
};

static const EmuApiSpec *emu_api_lookup(const char *name)
{
    size_t n = sizeof emu_api_table / sizeof emu_api_table[0];
    for (size_t i = 0; i < n; ++i)
        if (strcmp(emu_api_table[i].name, name) == 0)
            return &emu_api_table[i];
    return NULL;
}

static void emu_add_partial(Emu *e, const char *reason)
{
    if (!reason || !*reason) return;
    for (int i = 0; i < e->npartial; ++i)
        if (strcmp(e->partial_reasons[i], reason) == 0) return;
    if (e->npartial >= EMU_MAX_PARTIAL) return;
    snprintf(e->partial_reasons[e->npartial++], 48, "%s", reason);
}

static void emu_add_assumption(Emu *e, const char *kind, const EmuImport *imp,
                               uint64_t value, const char *detail)
{
    e->nassumptions_total++;
    if (e->nassumptions >= EMU_MAX_ASSUMPTIONS) {
        e->assumptions_truncated = 1;
        return;
    }
    EmuAssumption *a = &e->assumptions[e->nassumptions++];
    memset(a, 0, sizeof *a);
    a->step = e->step ? e->step : 1;
    a->kind = kind;
    if (imp) {
        a->api = imp->name;
        a->api_len = imp->name_len;
    }
    a->value = value;
    snprintf(a->detail, sizeof a->detail, "%s", detail ? detail : "");
}

static int emu_api_write(Emu *e, uint64_t addr, const void *src, size_t n,
                         const char *api)
{
    char reason[40];
    snprintf(reason, sizeof reason, "api:%s", api ? api : "write");
    return emu_mem_write(e, addr, src, n, reason);
}

static int emu_api_copy_mem(Emu *e, const char *api, uint64_t dst, uint64_t src,
                            uint64_t n, int overlap)
{
    if (n > 65536) n = 65536;
    char reason[40];
    snprintf(reason, sizeof reason, "api:%s", api);
    uint8_t tmp[256];
    if (overlap && dst > src && dst - src < n) {
        uint64_t left = n;
        while (left) {
            size_t chunk = left > sizeof tmp ? sizeof tmp : (size_t)left;
            uint64_t off = left - chunk;
            if (!emu_mem_read(e, src + off, tmp, chunk)) return 0;
            if (!emu_mem_write(e, dst + off, tmp, chunk, reason)) return 0;
            left -= chunk;
        }
        return 1;
    }
    for (uint64_t off = 0; off < n; ) {
        size_t chunk = (n - off) > sizeof tmp ? sizeof tmp : (size_t)(n - off);
        if (!emu_mem_read(e, src + off, tmp, chunk)) return 0;
        if (!emu_mem_write(e, dst + off, tmp, chunk, reason)) return 0;
        off += chunk;
    }
    return 1;
}

static int emu_api_zero_mem(Emu *e, const char *api, uint64_t dst, uint64_t n)
{
    uint8_t zeros[64];
    memset(zeros, 0, sizeof zeros);
    char reason[40];
    snprintf(reason, sizeof reason, "api:%s", api);
    for (uint64_t off = 0; off < n; ) {
        size_t chunk = (n - off) > sizeof zeros ? sizeof zeros : (size_t)(n - off);
        if (!emu_mem_write(e, dst + off, zeros, chunk, reason)) return 0;
        off += chunk;
    }
    return 1;
}

static int emu_handle_api(Emu *e, const EmuApiSpec *spec, const char *api,
                          const EmuImport *imp, const uint64_t *args, int nargs,
                          uint64_t *ret_out, int *known_out)
{
    uint64_t ret = 0;
    int known = spec != NULL;
    uint8_t kind = spec ? spec->kind : AK_ZERO;
    char detail[96] = "synthetic_return";
    int disappeared = 0;
    (void)nargs;
    switch (kind) {
    case AK_HANDLE:
        e->next_handle++;
        if (!e->next_handle) e->next_handle = 0x1000;
        ret = 0x1000 + (e->next_handle & 0xffffu);
        snprintf(detail, sizeof detail, "synthetic_nonzero_handle");
        break;
    case AK_IMAGEBASE:
        ret = e->image_base ? e->image_base : 0x140000000ull;
        snprintf(detail, sizeof detail, "synthetic_image_base");
        break;
    case AK_ONE:
        ret = 1;
        snprintf(detail, sizeof detail, "synthetic_success");
        break;
    case AK_STOP:
        ret = args[0];
        e->stop_requested = 1;
        snprintf(detail, sizeof detail, "synthetic_process_exit");
        break;
    case AK_RECT_CLIENT:
    case AK_RECT_WINDOW: {
        uint64_t dst = args[1];
        int32_t r[4] = { 0, 0, 0, 0 };
        if (kind == AK_RECT_CLIENT) { r[2] = 800; r[3] = 600; }
        else { r[2] = 1024; r[3] = 768; }
        if (!dst) { ret = 0; snprintf(detail, sizeof detail, "null_rect"); break; }
        if (!emu_api_write(e, dst, r, sizeof r, api)) { ret = 0; break; }
        ret = 1;
        snprintf(detail, sizeof detail, "wrote_rect_%dx%d", r[2], r[3]);
        break;
    }
    case AK_SETRECT: {
        uint64_t dst = args[0];
        int32_t r[4] = { (int32_t)args[1], (int32_t)args[2],
                         (int32_t)args[3], (int32_t)args[4] };
        if (!dst) { ret = 0; snprintf(detail, sizeof detail, "null_rect"); break; }
        if (!emu_api_write(e, dst, r, sizeof r, api)) { ret = 0; break; }
        ret = 1;
        snprintf(detail, sizeof detail, "wrote_rect_args");
        break;
    }
    case AK_BEGINPAINT: {
        uint64_t ps = args[1];
        e->next_handle++;
        ret = 0x1000 + (e->next_handle & 0xffffu);
        if (ps) {
            if (!emu_api_zero_mem(e, api, ps, 72)) { ret = 0; break; }
            if (!emu_api_write(e, ps, &ret, 8, api)) { ret = 0; break; }
        }
        snprintf(detail, sizeof detail, "synthetic_hdc_and_paintstruct");
        break;
    }
    case AK_MALLOC: {
        uint64_t size = (strcmp(api, "HeapAlloc") == 0) ? args[2] : args[0];
        int lim = 0;
        ret = emu_heap_alloc(e, size, &lim);
        if (lim) { emu_add_partial(e, "heap_limit"); snprintf(detail, sizeof detail, "heap_limit"); }
        else snprintf(detail, sizeof detail, "heap_alloc_0x%llx", (unsigned long long)size);
        break;
    }
    case AK_CALLOC: {
        __uint128_t prod = (__uint128_t)args[0] * args[1];
        if (prod > 0x8000000ull) { emu_add_partial(e, "heap_limit"); ret = 0; snprintf(detail, sizeof detail, "heap_limit"); break; }
        ret = emu_heap_alloc(e, (uint64_t)prod, &disappeared);
        if (disappeared) emu_add_partial(e, "heap_limit");
        snprintf(detail, sizeof detail, "heap_calloc");
        break;
    }
    case AK_REALLOC: {
        int lim = 0;
        ret = emu_heap_alloc(e, args[1], &lim);
        if (lim) emu_add_partial(e, "heap_limit");
        snprintf(detail, sizeof detail, "heap_realloc");
        break;
    }
    case AK_VALLOC: {
        int lim = 0;
        ret = emu_heap_alloc(e, args[1], &lim);
        if (lim) emu_add_partial(e, "heap_limit");
        snprintf(detail, sizeof detail, "synthetic_virtual_alloc");
        break;
    }
    case AK_MEMCPY:
        if (!emu_api_copy_mem(e, api, args[0], args[1], args[2],
                              strcmp(api, "memmove") == 0)) { ret = 0; break; }
        ret = args[0];
        snprintf(detail, sizeof detail, "copied_memory");
        break;
    case AK_MEMSET: {
        uint64_t n = args[2] > 65536 ? 65536 : args[2];
        uint8_t buf[64];
        memset(buf, (int)(args[1] & 0xff), sizeof buf);
        char reason[40];
        snprintf(reason, sizeof reason, "api:%s", api);
        for (uint64_t off = 0; off < n; ) {
            size_t chunk = (n - off) > sizeof buf ? sizeof buf : (size_t)(n - off);
            if (!emu_mem_write(e, args[0] + off, buf, chunk, reason)) { ret = 0; break; }
            off += chunk;
        }
        if (!e->fault) { ret = args[0]; snprintf(detail, sizeof detail, "filled_memory"); }
        break;
    }
    case AK_STRLEN: {
        uint64_t len = 0;
        while (len < 4096) {
            uint8_t b = 0;
            if (!emu_mem_read(e, args[0] + len, &b, 1)) break;
            if (!b) break;
            len++;
        }
        ret = len;
        snprintf(detail, sizeof detail, "synthetic_strlen");
        break;
    }
    case AK_WCSLEN: {
        uint64_t len = 0;
        while (len < 2048) {
            uint8_t b[2] = { 0, 0 };
            if (!emu_mem_read(e, args[0] + len * 2, b, 2)) break;
            if (!b[0] && !b[1]) break;
            len++;
        }
        ret = len;
        snprintf(detail, sizeof detail, "synthetic_wcslen");
        break;
    }
    case AK_GETPROC: {
        char nb[256];
        size_t nl = 0;
        if (!emu_read_cstr_quiet(e, args[1], nb, sizeof nb, &nl)) {
            ret = 0;
            snprintf(detail, sizeof detail, "getprocaddress_unreadable");
            break;
        }
        ret = emu_add_dynamic_import(e, nb, nl);
        if (ret) snprintf(detail, sizeof detail, "synthetic_import_stub");
        else { emu_add_partial(e, "import_stub_limit"); snprintf(detail, sizeof detail, "import_stub_limit"); }
        break;
    }
    case AK_GETCMD_W:
        ret = e->cmdline_w;
        snprintf(detail, sizeof detail, "synthetic_command_line");
        break;
    case AK_GETCMD_A:
        ret = e->cmdline_a;
        snprintf(detail, sizeof detail, "synthetic_command_line");
        break;
    case AK_GETMODFN_W:
    case AK_GETMODFN_A: {
        uint64_t buf = args[1];
        uint64_t cap = args[2];
        if (!buf || !cap) { ret = 0; break; }
        int wide = kind == AK_GETMODFN_W;
        uint64_t n = wide ? e->image_path_wchars : e->image_path_chars;
        if (n >= cap) n = cap - 1;
        if (n > 255) n = 255;
        if (!wide) {
            char tmp[520];
            uint64_t src = e->image_path_a;
            for (uint64_t i = 0; i < n; ++i) {
                uint8_t b = 0;
                if (!emu_read_byte_silent(e, src + i, &b)) { b = 0; break; }
                tmp[i] = (char)b;
            }
            tmp[n] = 0;
            if (!emu_api_write(e, buf, tmp, (size_t)n + 1, api)) { ret = 0; break; }
        } else {
            uint16_t tmp[260];
            uint64_t src = e->image_path_w;
            for (uint64_t i = 0; i < n; ++i) {
                uint8_t lo = 0, hi = 0;
                emu_read_byte_silent(e, src + i * 2, &lo);
                emu_read_byte_silent(e, src + i * 2 + 1, &hi);
                tmp[i] = (uint16_t)(lo | ((uint16_t)hi << 8));
            }
            tmp[n] = 0;
            if (!emu_api_write(e, buf, tmp, (size_t)(n + 1) * 2, api)) { ret = 0; break; }
        }
        ret = n;
        snprintf(detail, sizeof detail, "wrote_module_filename");
        break;
    }
    case AK_VPROTECT: {
        if (args[3]) {
            uint32_t oldp = 0x40;
            if (!emu_api_write(e, args[3], &oldp, 4, api)) { ret = 0; break; }
        }
        ret = 1;
        snprintf(detail, sizeof detail, "synthetic_virtual_protect");
        break;
    }
    case AK_GETLASTERR: {
        uint32_t err = 0;
        if (e->is_pe)
            memcpy(&err, e->synth + EMU_TEB_OFF + 0x68, 4);
        ret = err;
        snprintf(detail, sizeof detail, "synthetic_last_error");
        break;
    }
    case AK_SETLASTERR: {
        if (e->is_pe) {
            uint32_t err = (uint32_t)args[0];
            if (!emu_api_write(e, e->teb_base + 0x68, &err, 4, api)) { ret = 0; break; }
        }
        ret = 0;
        snprintf(detail, sizeof detail, "synthetic_last_error");
        break;
    }
    case AK_POINTER: {
        if (strcmp(api, "__acrt_iob_func") == 0)
            ret = e->globals_base + 0x200;
        else if (strcmp(api, "__p___argc") == 0)
            ret = e->globals_base + 0x00;
        else if (strcmp(api, "__p___argv") == 0)
            ret = e->globals_base + 0x08;
        else if (strcmp(api, "__p__environ") == 0)
            ret = e->globals_base + 0x50;
        else if (strcmp(api, "__p__fmode") == 0)
            ret = e->globals_base + 0x10;
        else if (strcmp(api, "__p__commode") == 0)
            ret = e->globals_base + 0x14;
        snprintf(detail, sizeof detail, "synthetic_crt_pointer");
        break;
    }
    case AK_ZERO:
    default:
        ret = 0;
        if (known) snprintf(detail, sizeof detail, "synthetic_default_zero");
        break;
    }
    if (!known) {
        e->unknown_imports++;
        emu_add_partial(e, "unknown_import");
        emu_add_assumption(e, "unknown_import", imp, ret,
                           "deterministic_default_return");
    } else {
        emu_add_assumption(e, "api_return", imp, ret, detail);
    }
    if (e->is_pe && e->fault && !strcmp(detail, "synthetic_return"))
        snprintf(detail, sizeof detail, "memory_fault");
    *ret_out = ret;
    *known_out = known;
    return e->fault ? 0 : 1;
}

/* --- Instruction execution ------------------------------------------------ */

static void emu_trace_row(Buf *trace, int *trace_n, uint64_t step, uint64_t va,
                          const char *mnemonic, uint64_t rax, uint64_t rsp,
                          const char *import_name)
{
    if (*trace_n >= 256) return;
    if (*trace_n) buf_ch(trace, ',');
    buf_ch(trace, '{'); int tf = 1;
    buf_dec_field(trace, "step", step, &tf);
    buf_hex_field(trace, "va", va, &tf);
    buf_key(trace, "mnemonic", &tf);
    buf_json_cstr(trace, mnemonic, strlen(mnemonic));
    if (import_name) {
        buf_key(trace, "import", &tf);
        buf_json_cstr(trace, import_name, strlen(import_name));
    }
    buf_hex_field(trace, "rax", rax, &tf);
    buf_hex_field(trace, "rsp", rsp, &tf);
    buf_ch(trace, '}');
    (*trace_n)++;
}

static int emit_emu_unsupported(Buf *out, uint64_t start_va,
                                const char *reason)
{
    const char *fmt = G.image_format == IMAGE_FMT_PE
        ? (G.coff_object ? "COFF" : (G.arch == REX_ARCH_X86_32 ? "PE32" : "PE32+"))
        : G.image_format == IMAGE_FMT_MACHO ? "Mach-O"
        : G.image_format == IMAGE_FMT_ELF ? (G.elf_class == 1 ? "ELF32" : "ELF64")
        : "unknown";
    const char *arch = rex_arch_name(G.arch);
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_hex_field(out, "start_va", start_va, &f);
    buf_key(out, "status", &f); buf_json_cstr(out, "unsupported", 11);
    buf_bool_field(out, "supported", 0, &f);
    buf_bool_field(out, "completed", 0, &f);
    buf_key(out, "stop_reason", &f); buf_json_cstr(out, "unsupported_format", 18);
    buf_key(out, "reason", &f); buf_json_cstr(out, reason, strlen(reason));
    buf_key(out, "image_format", &f); buf_json_cstr(out, fmt, strlen(fmt));
    buf_key(out, "architecture", &f); buf_json_cstr(out, arch, strlen(arch));
    buf_dec_field(out, "steps", 0, &f);
    buf_bool_field(out, "partial", 1, &f);
    buf_lit(out, ",\"partial_reasons\":[\"unsupported_format\"]");
    buf_key(out, "confidence", &f); buf_json_cstr(out, "unknown", 7);
    buf_key(out, "provenance", &f);
    buf_lit(out, "{\"engine\":\"rex-emu\",\"mode\":\"bounded_concrete\"}");
    buf_ch(out, '}');
    return AN_OK;
}

static int emit_emu_query(Buf *out, uint64_t start_va, uint64_t max_steps,
                          const uint8_t *argstr, size_t arg_len)
{
    if (!start_va) return AN_ERR_ARGS;
    if (max_steps == 0) max_steps = 1024;
    if (max_steps > 16384) max_steps = 16384;

    int is_pe = G.image_format == IMAGE_FMT_PE && G.arch == REX_ARCH_X86_64
                && !G.coff_object;
    int is_elf = G.image_format == IMAGE_FMT_ELF && G.arch == REX_ARCH_X86_64;
    if (!is_pe && !is_elf) {
        const char *reason = G.image_format == IMAGE_FMT_MACHO
            ? "mach_o_emulation_not_supported"
            : G.image_format == IMAGE_FMT_PE && G.arch == REX_ARCH_X86_32
            ? "pe32_x86_emulation_not_supported"
            : G.image_format == IMAGE_FMT_PE && G.coff_object
            ? "coff_object_emulation_not_supported"
            : "architecture_emulation_not_supported";
        return emit_emu_unsupported(out, start_va, reason);
    }

    uint64_t off = 0, span = 0;
    if (lookup_va_kind(start_va, &off, &span) != AN_OK || !span)
        return AN_ERR_UNMAPPED;

    uint64_t argvals[EMU_MAX_ARGS];
    int nargs = 0;
    if (!emu_parse_args(argstr, arg_len, argvals, EMU_MAX_ARGS, &nargs))
        return AN_ERR_ARGS;

    Emu e;
    memset(&e, 0, sizeof e);
    e.is_pe = is_pe;
    e.image_base = G.image_format == IMAGE_FMT_PE ? G.pe_image_base : 0;
    e.stack_size = is_pe ? EMU_PE_STACK_SIZE : EMU_STACK_SIZE;
    e.stack_base = 0x7ff000000000ull;
    e.stack = calloc(1, e.stack_size);
    if (!e.stack) return AN_ERR_OOM;
    e.heap_base = 0x7ff100000000ull;
    e.heap_size = is_pe ? EMU_HEAP_SIZE : 0;
    if (is_pe) {
        e.heap = calloc(1, e.heap_size);
        e.synth_base = 0x7ff200000000ull;
        e.synth_size = EMU_SYNTH_SIZE;
        e.synth = calloc(1, e.synth_size);
        if (!e.heap || !e.synth) {
            free(e.stack); free(e.heap); free(e.synth);
            return AN_ERR_OOM;
        }
        if (!emu_build_imports(&e)) {
            free(e.stack); free(e.heap); free(e.synth);
            free(e.imports); free(e.dyn_names);
            return AN_ERR_OOM;
        }
        e.next_handle = 0;
        emu_setup_synthetic(&e);
    }
    e.stub_base = 0x7ff300000000ull;

    uint64_t sentinel = 0xdeadbeefcafef00dull;
    if (is_pe) {
        uint64_t init_rsp = e.stack_base + e.stack_size - 0x100;
        init_rsp &= ~0xfull;
        e.r[ER_RSP] = init_rsp;
        memcpy(e.stack + (init_rsp - e.stack_base), &sentinel, 8);
        int win_regs[4] = { ER_RCX, ER_RDX, ER_R8, ER_R9 };
        for (int i = 0; i < nargs; ++i) {
            if (i < 4) e.r[win_regs[i]] = argvals[i];
            else {
                uint64_t slot = init_rsp + 0x28 + (uint64_t)(i - 4) * 8;
                if (!emu_region_contains(e.stack_base, e.stack_size, slot, 8))
                    break;
                memcpy(e.stack + (slot - e.stack_base), &argvals[i], 8);
            }
        }
    } else {
        uint64_t top = e.stack_base + e.stack_size - 8;
        e.r[ER_RSP] = top;
        memcpy(e.stack + (top - e.stack_base), &sentinel, 8);
        int sysv_regs[6] = { ER_RDI, ER_RSI, ER_RDX, ER_RCX, ER_R8, ER_R9 };
        for (int i = 0; i < nargs && i < 6; ++i)
            e.r[sysv_regs[i]] = argvals[i];
    }
    uint64_t initial_r[16];
    memcpy(initial_r, e.r, sizeof initial_r);
    uint64_t initial_xmm[16][2];
    memcpy(initial_xmm, e.xmm, sizeof initial_xmm);

    csh h = 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) {
        free(e.stack); free(e.heap); free(e.synth);
        free(e.imports); free(e.dyn_names);
        return AN_ERR_OOM;
    }
    cs_option(h, CS_OPT_SYNTAX, CS_OPT_SYNTAX_INTEL);
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    uint64_t rip = start_va;
    uint64_t steps = 0;
    int stop_code = 0; /* 0 complete, 1 step, 2 unsupported, 3 fault, 4 decode,
                          5 call depth, 6 time */
    const char *reason = "complete";
    Buf trace = {0};
    int trace_n = 0;
    int trace_truncated = 0;
    uint64_t time_start = runtime_now_ms();
    while (steps < max_steps) {
        e.step = steps + 1;
        if (is_pe && e.nimports) {
            size_t imp_idx = 0;
            if (emu_import_stub_lookup(&e, rip, &imp_idx)) {
                EmuImport *imp = &e.imports[imp_idx];
                char api[96];
                size_t al = imp->name_len < sizeof api - 1 ? imp->name_len : sizeof api - 1;
                memcpy(api, imp->name, al);
                api[al] = 0;
                const EmuApiSpec *spec = emu_api_lookup(api);
                int ncap = spec ? spec->argc : 4;
                if (ncap > EMU_MAX_CALL_ARGS) ncap = EMU_MAX_CALL_ARGS;
                if (ncap < 0) ncap = 0;
                uint64_t old_rsp = e.r[ER_RSP];
                uint64_t args[EMU_MAX_CALL_ARGS];
                memset(args, 0, sizeof args);
                int win_regs[4] = { ER_RCX, ER_RDX, ER_R8, ER_R9 };
                for (int i = 0; i < ncap; ++i) {
                    if (i < 4) args[i] = e.r[win_regs[i]];
                    else {
                        uint64_t slot = old_rsp + 0x28 + (uint64_t)(i - 4) * 8;
                        if (!emu_mem_read(&e, slot, &args[i], 8)) break;
                    }
                }
                EmuCall row;
                memset(&row, 0, sizeof row);
                row.step = steps + 1;
                row.site = e.last_site;
                row.stub = rip;
                row.name = imp->name;
                row.name_len = imp->name_len;
                row.lib = imp->lib;
                row.lib_len = imp->lib_len;
                row.nargs = (uint8_t)ncap;
                for (int i = 0; i < ncap; ++i) {
                    row.args[i].value = args[i];
                    if (args[i]) {
                        int skind = 0;
                        char sbuf[80];
                        size_t slen = 0;
                        if (emu_decode_ptr_string(&e, args[i], &skind, sbuf,
                                                  sizeof sbuf, &slen)
                            && slen > 0) {
                            if (e.call_str_used + slen <= EMU_CALL_STR_CAP) {
                                row.args[i].soff = (uint16_t)e.call_str_used;
                                row.args[i].slen = (uint8_t)slen;
                                row.args[i].skind = (uint8_t)skind;
                                memcpy(e.call_strs + e.call_str_used, sbuf, slen);
                                e.call_str_used += slen;
                            }
                        }
                    }
                }
                uint64_t retaddr = 0;
                if (!e.fault && !emu_mem_read(&e, old_rsp, &retaddr, 8)) {
                    stop_code = 3;
                    reason = e.fault_reason;
                }
                if (!e.fault)
                    e.r[ER_RSP] = old_rsp + 8;
                if (e.call_depth) e.call_depth--;
                uint64_t rv = 0;
                int known = 0;
                if (!e.fault)
                    emu_handle_api(&e, spec, api, imp, args, ncap, &rv, &known);
                row.ret = rv;
                row.known = (uint8_t)known;
                e.ncalls_total++;
                if (e.ncalls < EMU_MAX_CALLS) e.calls[e.ncalls++] = row;
                else e.calls_truncated = 1;
                if (!e.fault) e.r[ER_RAX] = rv;
                if (e.fault) {
                    stop_code = 3;
                    reason = e.fault_reason;
                }
                emu_trace_row(&trace, &trace_n, steps + 1, rip, "import",
                              e.r[ER_RAX], e.r[ER_RSP], api);
                if (trace_n >= 256) trace_truncated = 1;
                steps++;
                if (stop_code) break;
                if (e.stop_requested) {
                    stop_code = 0;
                    reason = "process_exit";
                    break;
                }
                if (retaddr == sentinel) {
                    stop_code = 0;
                    reason = "complete";
                    rip = sentinel;
                    break;
                }
                rip = retaddr;
                if (steps >= max_steps) {
                    stop_code = 1;
                    reason = "step_limit";
                    break;
                }
                continue;
            }
        }
        uint64_t boff = 0, bspan = 0;
        if (lookup_va_kind(rip, &boff, &bspan) != AN_OK || !bspan) {
            stop_code = 3; reason = "unmapped_pc"; e.fault = 1; break;
        }
        cs_insn *insn = NULL;
        size_t cnt = cs_disasm(h, G.map + boff, bspan < 15 ? (size_t)bspan : 15,
                               rip, 0, &insn);
        if (cnt == 0) {
            stop_code = 4; reason = "decode_error"; break;
        }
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
        } else if (id == X86_INS_MOV || id == X86_INS_MOVABS
                   || id == X86_INS_MOVZX || id == X86_INS_MOVSX || id == X86_INS_MOVSXD) {
            if (x && x->op_count >= 2 && emu_read_op(&e, x, &x->operands[1], rip, ci->size, &a)) {
                if ((id == X86_INS_MOVSX || id == X86_INS_MOVSXD) && width < 8) {
                    unsigned sb = x->operands[1].size * 8;
                    if (sb && sb < 64) a = (uint64_t)((int64_t)(a << (64 - sb)) >> (64 - sb));
                } else if (id == X86_INS_MOVZX && width < 8) {
                    unsigned sb = x->operands[1].size * 8;
                    if (sb && sb < 64) a &= (1ull << sb) - 1;
                }
                if (emu_write_op(&e, x, &x->operands[0], rip, ci->size, a)) did = 1;
            }
        } else if (id == X86_INS_LEA) {
            if (x && x->op_count >= 2 && x->operands[1].type == X86_OP_MEM) {
                uint64_t ea = 0;
                emu_ea(&e, x, &x->operands[1], rip, ci->size, &ea);
                if (emu_write_op(&e, x, &x->operands[0], rip, ci->size, ea)) did = 1;
            }
        } else if (id == X86_INS_MOVUPS || id == X86_INS_MOVAPS
                   || id == X86_INS_MOVDQU || id == X86_INS_MOVDQA) {
            if (x && x->op_count >= 2) {
                size_t vn = x->operands[0].size;
                if (vn > 16) vn = 16;
                if (vn == 4 || vn == 8 || vn == 16) {
                    uint8_t vbuf[16];
                    if (emu_read_vec(&e, x, &x->operands[1], rip, ci->size, vbuf, vn)
                        && emu_write_vec(&e, x, &x->operands[0], rip, ci->size, vbuf, vn))
                        did = 1;
                }
            }
        } else if (id == X86_INS_MOVD || id == X86_INS_MOVQ
                   || id == X86_INS_MOVSS || id == X86_INS_MOVSD) {
            if (x && x->op_count >= 2
                && (emu_reg_xmm_idx(x->operands[0].reg) >= 0
                    || emu_reg_xmm_idx(x->operands[1].reg) >= 0)) {
                size_t vn = id == X86_INS_MOVD ? 4 : id == X86_INS_MOVSS ? 4
                            : (id == X86_INS_MOVQ || id == X86_INS_MOVSD) ? 8 : 0;
                if (vn) {
                    uint8_t vbuf[16];
                    if (emu_read_vec(&e, x, &x->operands[1], rip, ci->size, vbuf, vn)
                        && emu_write_vec(&e, x, &x->operands[0], rip, ci->size, vbuf, vn))
                        did = 1;
                }
            }
        } else if (id == X86_INS_PXOR || id == X86_INS_XORPS || id == X86_INS_XORPD) {
            if (x && x->op_count >= 2) {
                uint8_t va2[16], vb2[16];
                if (emu_read_vec(&e, x, &x->operands[0], rip, ci->size, va2, 16)
                    && emu_read_vec(&e, x, &x->operands[1], rip, ci->size, vb2, 16)) {
                    for (int i = 0; i < 16; ++i) va2[i] ^= vb2[i];
                    if (emu_write_vec(&e, x, &x->operands[0], rip, ci->size, va2, 16))
                        did = 1;
                }
            }
        } else if (id == X86_INS_ADD || id == X86_INS_SUB || id == X86_INS_CMP
                   || id == X86_INS_XOR || id == X86_INS_AND || id == X86_INS_OR
                   || id == X86_INS_TEST || id == X86_INS_ADC || id == X86_INS_SBB) {
            if (x && x->op_count >= 2
                && emu_read_op(&e, x, &x->operands[0], rip, ci->size, &a)
                && emu_read_op(&e, x, &x->operands[1], rip, ci->size, &b)) {
                unsigned bits = width * 8;
                if (bits == 0 || bits > 64) bits = 64;
                uint64_t mask = bits == 64 ? ~0ull : ((1ull << bits) - 1);
                unsigned cin = (e.flags & 4) ? 1 : 0;
                if (id == X86_INS_ADD) {
                    r = (a + b) & mask;
                    emu_set_add_flags(&e, a, b, r, bits, 0, 0);
                    emu_write_op(&e, x, &x->operands[0], rip, ci->size, r); did = 1;
                } else if (id == X86_INS_ADC) {
                    r = (a + b + cin) & mask;
                    emu_set_add_flags(&e, a, b, r, bits, 0, cin);
                    emu_write_op(&e, x, &x->operands[0], rip, ci->size, r); did = 1;
                } else if (id == X86_INS_SUB || id == X86_INS_CMP) {
                    r = (a - b) & mask;
                    emu_set_add_flags(&e, a, b, r, bits, 1, 0);
                    if (id == X86_INS_SUB) emu_write_op(&e, x, &x->operands[0], rip, ci->size, r);
                    did = 1;
                } else if (id == X86_INS_SBB) {
                    r = (a - b - cin) & mask;
                    emu_set_add_flags(&e, a, b, r, bits, 1, cin);
                    emu_write_op(&e, x, &x->operands[0], rip, ci->size, r); did = 1;
                } else {
                    r = id == X86_INS_XOR ? a ^ b : id == X86_INS_AND ? a & b
                        : id == X86_INS_OR ? a | b : a & b;
                    r &= mask;
                    emu_set_logic_flags(&e, r, bits);
                    if (id != X86_INS_TEST)
                        emu_write_op(&e, x, &x->operands[0], rip, ci->size, r);
                    did = 1;
                }
            }
        } else if (id == X86_INS_SHL || id == X86_INS_SAL || id == X86_INS_SHR
                   || id == X86_INS_SAR) {
            if (x && x->op_count >= 2
                && emu_read_op(&e, x, &x->operands[0], rip, ci->size, &a)
                && emu_read_op(&e, x, &x->operands[1], rip, ci->size, &b)) {
                unsigned bits = width * 8;
                if (bits == 0 || bits > 64) bits = 64;
                uint64_t mask = bits == 64 ? ~0ull : ((1ull << bits) - 1);
                unsigned cnt = (unsigned)(b & (bits - 1));
                r = a & mask;
                if (id == X86_INS_SHL || id == X86_INS_SAL) r = (r << cnt) & mask;
                else if (id == X86_INS_SHR) r = (r >> cnt) & mask;
                else {
                    if (bits < 64) {
                        int64_t sv = (int64_t)((a << (64 - bits)) >> (64 - bits));
                        r = (uint64_t)(sv >> cnt) & mask;
                    } else {
                        r = (uint64_t)((int64_t)a >> cnt);
                    }
                }
                emu_set_logic_flags(&e, r, bits);
                if (cnt) {
                    int cfbit = 0;
                    if (id == X86_INS_SHL || id == X86_INS_SAL)
                        cfbit = (int)((a >> (bits - cnt)) & 1);
                    else cfbit = (int)((a >> (cnt - 1)) & 1);
                    if (cfbit) e.flags |= 4;
                }
                emu_write_op(&e, x, &x->operands[0], rip, ci->size, r);
                did = 1;
            }
        } else if (id == X86_INS_IMUL || id == X86_INS_MUL) {
            if (x && x->op_count >= 1) {
                int bits = width * 8;
                if (bits == 0 || bits > 64) bits = 64;
                if (x->op_count >= 2) {
                    uint64_t lhs = 0, rhs = 0;
                    if (emu_read_op(&e, x, &x->operands[0], rip, ci->size, &lhs)
                        && emu_read_op(&e, x, &x->operands[x->op_count >= 3 ? 2 : 1],
                                       rip, ci->size, &rhs)) {
                        uint64_t prod;
                        if (bits == 64) prod = (uint64_t)((int64_t)lhs * (int64_t)rhs);
                        else if (bits == 32) prod = (uint32_t)((int32_t)lhs * (int32_t)rhs);
                        else if (bits == 16) prod = (uint16_t)((int16_t)lhs * (int16_t)rhs);
                        else prod = (uint8_t)((int8_t)lhs * (int8_t)rhs);
                        if (emu_write_op(&e, x, &x->operands[0], rip, ci->size, prod)) {
                            e.flags = 0;
                            did = 1;
                        }
                    }
                } else {
                    uint64_t src = 0;
                    if (emu_read_op(&e, x, &x->operands[0], rip, ci->size, &src) && src) {
                        if (id == X86_INS_MUL) {
                            if (bits == 64) {
                                __uint128_t p = (__uint128_t)e.r[ER_RAX] * src;
                                e.r[ER_RAX] = (uint64_t)p;
                                e.r[ER_RDX] = (uint64_t)(p >> 64);
                            } else if (bits == 32) {
                                uint64_t p = (uint64_t)(uint32_t)e.r[ER_RAX] * (uint32_t)src;
                                e.r[ER_RAX] = (uint32_t)p;
                                e.r[ER_RDX] = (uint32_t)(p >> 32);
                            }
                        } else {
                            if (bits == 64) {
                                __int128 p = (__int128)(int64_t)e.r[ER_RAX] * (int64_t)src;
                                e.r[ER_RAX] = (uint64_t)p;
                                e.r[ER_RDX] = (uint64_t)(((__uint128_t)p) >> 64);
                            } else if (bits == 32) {
                                int64_t p = (int64_t)(int32_t)e.r[ER_RAX] * (int32_t)src;
                                e.r[ER_RAX] = (uint32_t)p;
                                e.r[ER_RDX] = (uint32_t)(p >> 32);
                            }
                        }
                        e.flags = 0;
                        did = 1;
                    }
                }
            }
        } else if (id == X86_INS_INC || id == X86_INS_DEC || id == X86_INS_NEG || id == X86_INS_NOT) {
            if (x && x->op_count >= 1 && emu_read_op(&e, x, &x->operands[0], rip, ci->size, &a)) {
                unsigned bits = width * 8;
                if (bits == 0 || bits > 64) bits = 64;
                uint64_t mask = bits == 64 ? ~0ull : ((1ull << bits) - 1);
                unsigned cin = (e.flags & 4) ? 1 : 0;
                if (id == X86_INS_INC) { r = (a + 1) & mask; emu_set_add_flags(&e, a, 1, r, bits, 0, 0); }
                else if (id == X86_INS_DEC) { r = (a - 1) & mask; emu_set_add_flags(&e, a, 1, r, bits, 1, 0); }
                else if (id == X86_INS_NEG) { r = (0 - a) & mask; emu_set_add_flags(&e, 0, a, r, bits, 1, 0); }
                else { r = (~a) & mask; emu_set_logic_flags(&e, r, bits); }
                (void)cin;
                emu_write_op(&e, x, &x->operands[0], rip, ci->size, r); did = 1;
            }
        } else if (id == X86_INS_PUSH) {
            if (x && x->op_count >= 1 && emu_read_op(&e, x, &x->operands[0], rip, ci->size, &a)) {
                e.r[ER_RSP] -= 8;
                uint64_t nv = a & (x->operands[0].size == 4 ? 0xffffffffu : ~0ull);
                if (emu_mem_write(&e, e.r[ER_RSP], &nv, 8, "stack")) did = 1;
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
            if (e.call_depth >= 128) {
                stop_code = 5; reason = "call_depth_limit"; break;
            }
            e.r[ER_RSP] -= 8;
            if (emu_mem_write(&e, e.r[ER_RSP], &next, 8, "stack")) {
                if (x && x->op_count >= 1
                    && emu_read_op(&e, x, &x->operands[0], rip, ci->size, &a)) {
                    e.call_depth++;
                    e.last_site = rip;
                    next = a;
                    did = 1;
                }
            }
        } else if (id == X86_INS_RET) {
            uint64_t ret = 0;
            if (emu_mem_read(&e, e.r[ER_RSP], &ret, 8)) {
                e.r[ER_RSP] += 8;
                uint64_t imm = 0;
                if (x && x->op_count >= 1 && x->operands[0].type == X86_OP_IMM)
                    imm = (uint64_t)x->operands[0].imm;
                if (imm) e.r[ER_RSP] += imm;
                if (e.call_depth) e.call_depth--;
                if (ret == sentinel) { did = 1; next = ret; }
                else { next = ret; did = 1; }
            }
        } else if (id == X86_INS_JMP) {
            if (x && x->op_count >= 1
                && emu_read_op(&e, x, &x->operands[0], rip, ci->size, &a)) {
                e.last_site = rip;
                next = a;
                did = 1;
            }
        } else if (emu_is_jcc(id)) {
            int take;
            if (id == X86_INS_JECXZ) take = (e.r[ER_RCX] & 0xffffffffu) == 0;
            else if (id == X86_INS_JRCXZ) take = e.r[ER_RCX] == 0;
            else take = emu_cond_eval(id, e.flags);
            if (take && x && x->op_count >= 1)
                emu_read_op(&e, x, &x->operands[0], rip, ci->size, &a), next = a;
            did = 1;
        } else if (emu_is_setcc(id)) {
            if (x && x->op_count >= 1) {
                uint64_t v = (uint64_t)emu_cond_eval(id, e.flags);
                if (emu_write_op(&e, x, &x->operands[0], rip, ci->size, v)) did = 1;
            }
        } else if (id == X86_INS_XCHG) {
            if (x && x->op_count >= 2
                && emu_read_op(&e, x, &x->operands[0], rip, ci->size, &a)
                && emu_read_op(&e, x, &x->operands[1], rip, ci->size, &b)) {
                if (emu_write_op(&e, x, &x->operands[0], rip, ci->size, b)
                    && emu_write_op(&e, x, &x->operands[1], rip, ci->size, a))
                    did = 1;
            }
        } else if (id == X86_INS_LEAVE) {
            e.r[ER_RSP] = e.r[ER_RBP];
            uint64_t v = 0;
            if (emu_mem_read(&e, e.r[ER_RSP], &v, 8)) {
                e.r[ER_RSP] += 8;
                e.r[ER_RBP] = v;
            }
            did = 1;
        } else if (id == X86_INS_CDQ) {
            e.r[ER_RDX] = ((int32_t)e.r[ER_RAX] < 0) ? 0xffffffffu : 0; did = 1;
        } else if (id == X86_INS_CQO) {
            e.r[ER_RDX] = ((int64_t)e.r[ER_RAX] < 0) ? ~0ull : 0; did = 1;
        } else if (id == X86_INS_CDQE) {
            e.r[ER_RAX] = (uint64_t)(int64_t)(int32_t)e.r[ER_RAX]; did = 1;
        } else if (id == X86_INS_CWDE) {
            e.r[ER_RAX] = (uint64_t)(uint32_t)(int16_t)(e.r[ER_RAX] & 0xffff); did = 1;
        } else if (id == X86_INS_BSWAP) {
            if (x && x->op_count >= 1 && emu_read_op(&e, x, &x->operands[0], rip, ci->size, &a)) {
                if (width == 4) r = __builtin_bswap32((uint32_t)a);
                else if (width == 8) r = __builtin_bswap64(a);
                else r = __builtin_bswap16((uint16_t)a);
                if (emu_write_op(&e, x, &x->operands[0], rip, ci->size, r)) did = 1;
            }
        } else if (id == X86_INS_CMPXCHG) {
            if (x && x->op_count >= 2
                && emu_read_op(&e, x, &x->operands[0], rip, ci->size, &a)
                && emu_read_op(&e, x, &x->operands[1], rip, ci->size, &b)) {
                unsigned bits = width * 8;
                if (bits == 0 || bits > 64) bits = 64;
                uint64_t mask = bits == 64 ? ~0ull : ((1ull << bits) - 1);
                uint64_t acc = e.r[ER_RAX] & mask;
                if ((a & mask) == acc) {
                    emu_write_op(&e, x, &x->operands[0], rip, ci->size, b & mask);
                    e.flags = (e.flags & ~1ull) | 1ull;
                } else {
                    e.r[ER_RAX] = a & mask;
                    e.flags &= ~1ull;
                }
                did = 1;
            }
        } else if (id == X86_INS_DIV || id == X86_INS_IDIV) {
            if (x && x->op_count >= 1
                && emu_read_op(&e, x, &x->operands[0], rip, ci->size, &a)) {
                unsigned bits = width * 8;
                if (a == 0) {
                    e.fault = 1;
                    snprintf(e.fault_reason, sizeof e.fault_reason, "divide_by_zero");
                } else if (bits == 64) {
                    __uint128_t num = ((__uint128_t)e.r[ER_RDX] << 64) | e.r[ER_RAX];
                    if (id == X86_INS_IDIV) {
                        __int128 sn = (__int128)num, sd = (__int128)((int64_t)a);
                        e.r[ER_RAX] = (uint64_t)(sn / sd);
                        e.r[ER_RDX] = (uint64_t)(sn % sd);
                    } else {
                        e.r[ER_RAX] = (uint64_t)(num / a);
                        e.r[ER_RDX] = (uint64_t)(num % a);
                    }
                    did = 1;
                } else if (bits == 32) {
                    uint64_t num = ((uint64_t)(uint32_t)e.r[ER_RDX] << 32) | (uint32_t)e.r[ER_RAX];
                    if (id == X86_INS_IDIV) {
                        int64_t sn = (int64_t)(int32_t)num;
                        int32_t sd = (int32_t)a;
                        e.r[ER_RAX] = (uint32_t)(sn / sd);
                        e.r[ER_RDX] = (uint32_t)(sn % sd);
                    } else {
                        uint32_t d32 = (uint32_t)a;
                        e.r[ER_RAX] = (uint32_t)(num / d32);
                        e.r[ER_RDX] = (uint32_t)(num % d32);
                    }
                    did = 1;
                }
            }
        } else {
            /* Unsupported: emit a row and stop. */
            if (trace_n < 256) {
                emu_trace_row(&trace, &trace_n, steps + 1, rip, ci->mnemonic,
                              0, e.r[ER_RSP], NULL);
            }
            stop_code = e.fault ? 3 : 2;
            reason = e.fault ? e.fault_reason : "unsupported_instruction";
            steps++;
            cs_free(insn, cnt);
            break;
        }
        if (!did) {
            if (trace_n < 256) {
                emu_trace_row(&trace, &trace_n, steps + 1, rip, ci->mnemonic,
                              0, e.r[ER_RSP], NULL);
            } else trace_truncated = 1;
            stop_code = e.fault ? 3 : 2;
            reason = e.fault ? e.fault_reason : "unsupported_instruction";
            steps++;
            cs_free(insn, cnt);
            break;
        }
        if (trace_n < 256) {
            emu_trace_row(&trace, &trace_n, steps + 1, rip, ci->mnemonic,
                          e.r[ER_RAX], e.r[ER_RSP], NULL);
        } else trace_truncated = 1;
        cs_free(insn, cnt);
        steps++;
        rip = next;
        if (id == X86_INS_RET && rip == sentinel) {
            stop_code = 0; reason = "complete"; break;
        }
        if (e.fault) { stop_code = 3; reason = e.fault_reason; break; }
        if (steps >= max_steps) { stop_code = 1; reason = "step_limit"; break; }
        if ((steps & 255u) == 0 && runtime_now_ms() - time_start > 5000) {
            stop_code = 6; reason = "time_limit"; break;
        }
    }
    if (stop_code != 0)
        emu_add_partial(&e, reason);
    int completed = stop_code == 0;
    int partial = stop_code != 0 || e.unknown_imports > 0 || e.npartial > 0;
    const char *status = !partial ? "complete" : "partial";
    const char *confidence = (!partial && e.nassumptions_total == 0) ? "exact"
                             : partial ? "partial" : "assumed";
    const char *fmt = is_pe ? "PE32+" : (G.elf_class == 1 ? "ELF32" : "ELF64");
    const char *arch = is_pe ? "x86-64" : rex_arch_name(G.arch);

    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "schema_version", 1, &f);
    buf_hex_field(out, "start_va", start_va, &f);
    buf_key(out, "status", &f); buf_json_cstr(out, status, strlen(status));
    buf_key(out, "image_format", &f); buf_json_cstr(out, fmt, strlen(fmt));
    buf_key(out, "architecture", &f); buf_json_cstr(out, arch, strlen(arch));
    buf_key(out, "abi", &f);
    buf_json_cstr(out, is_pe ? "win64" : "sysv", is_pe ? 5 : 4);
    buf_dec_field(out, "steps", steps, &f);
    buf_bool_field(out, "completed", completed, &f);
    buf_key(out, "stop_reason", &f); buf_json_cstr(out, reason, strlen(reason));
    buf_bool_field(out, "partial", partial, &f);
    buf_key(out, "partial_reasons", &f); buf_ch(out, '[');
    for (int i = 0; i < e.npartial; ++i) {
        if (i) buf_ch(out, ',');
        buf_json_cstr(out, e.partial_reasons[i], strlen(e.partial_reasons[i]));
    }
    buf_ch(out, ']');
    buf_key(out, "confidence", &f);
    buf_json_cstr(out, confidence, strlen(confidence));
    buf_key(out, "provenance", &f);
    buf_lit(out, "{\"engine\":\"rex-emu\",\"mode\":\"bounded_concrete\",\"image_format\":");
    buf_json_cstr(out, fmt, strlen(fmt));
    buf_lit(out, ",\"architecture\":");
    buf_json_cstr(out, arch, strlen(arch));
    buf_lit(out, ",\"abi\":");
    buf_json_cstr(out, is_pe ? "win64" : "sysv", is_pe ? 5 : 4);
    buf_lit(out, ",\"synthetic_runtime\":");
    buf_lit(out, is_pe ? "true" : "false");
    buf_lit(out, ",\"assumptions\":");
    buf_dec(out, e.nassumptions_total);
    buf_ch(out, '}');
    buf_hex_field(out, "return_value", e.r[ER_RAX], &f);
    buf_hex_field(out, "rip", rip, &f);
    buf_hex_field(out, "rsp", e.r[ER_RSP], &f);
    if (is_pe) {
        buf_hex_field(out, "gs_base", e.gs_base, &f);
        buf_hex_field(out, "teb", e.teb_base, &f);
        buf_hex_field(out, "peb", e.peb_base, &f);
    }
    buf_key(out, "registers", &f); buf_ch(out, '{');
    int rf = 1;
    static const char *rn[16] = { "rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
                                  "r8","r9","r10","r11","r12","r13","r14","r15" };
    for (int i = 0; i < 16; ++i) buf_hex_field(out, rn[i], e.r[i], &rf);
    buf_ch(out, '}');
    buf_key(out, "modified_registers", &f); buf_ch(out, '{');
    int mf = 1;
    for (int i = 0; i < 16; ++i) {
        if (e.r[i] == initial_r[i]) continue;
        buf_key(out, rn[i], &mf);
        buf_ch(out, '{'); int bf = 1;
        buf_hex_field(out, "before", initial_r[i], &bf);
        buf_hex_field(out, "after", e.r[i], &bf);
        buf_ch(out, '}');
    }
    buf_ch(out, '}');
    buf_key(out, "xmm_modified", &f);
    int any_xmm = 0;
    for (int i = 0; i < 16; ++i) {
        if (memcmp(e.xmm[i], initial_xmm[i], 16) == 0) continue;
        if (!any_xmm) buf_ch(out, '{');
        int xf = any_xmm == 0;
        char xn[8];
        snprintf(xn, sizeof xn, "xmm%d", i);
        buf_key(out, xn, &xf);
        buf_ch(out, '[');
        buf_hex_str(out, e.xmm[i][0]);
        buf_ch(out, ',');
        buf_hex_str(out, e.xmm[i][1]);
        buf_ch(out, ']');
        any_xmm++;
    }
    if (any_xmm) buf_ch(out, '}'); else buf_lit(out, "{}");
    buf_lit(out, ",\"trace\":[");
    if (trace.data && trace.len) buf_put(out, trace.data, trace.len);
    buf_ch(out, ']');
    buf_bool_field(out, "trace_truncated", trace_truncated, &f);
    buf_key(out, "calls", &f); buf_ch(out, '[');
    for (size_t i = 0; i < e.ncalls; ++i) {
        const EmuCall *c = &e.calls[i];
        if (i) buf_ch(out, ',');
        buf_ch(out, '{'); int cf = 1;
        buf_dec_field(out, "step", c->step, &cf);
        buf_hex_field(out, "site", c->site, &cf);
        buf_hex_field(out, "stub", c->stub, &cf);
        buf_key(out, "import", &cf); buf_json_str(out, c->name, c->name_len);
        buf_key(out, "library", &cf); buf_json_str(out, c->lib, c->lib_len);
        buf_key(out, "args", &cf); buf_ch(out, '[');
        for (int ai = 0; ai < c->nargs; ++ai) {
            if (ai) buf_ch(out, ',');
            buf_ch(out, '{'); int af = 1;
            buf_dec_field(&g_out, "index", (uint64_t)ai, &af);
            buf_hex_field(&g_out, "value", c->args[ai].value, &af);
            if (c->args[ai].slen && c->args[ai].soff + c->args[ai].slen <= EMU_CALL_STR_CAP) {
                const char *sptr = e.call_strs + c->args[ai].soff;
                buf_key(&g_out, "string", &af);
                buf_json_str(&g_out, (const uint8_t *)sptr, c->args[ai].slen);
                if (c->args[ai].skind == 2) {
                    buf_key(&g_out, "wide_string", &af);
                    buf_json_str(&g_out, (const uint8_t *)sptr, c->args[ai].slen);
                }
            }
            buf_ch(&g_out, '}');
        }
        buf_ch(&g_out, ']');
        buf_hex_field(out, "return_value", c->ret, &cf);
        buf_bool_field(out, "known", c->known, &cf);
        buf_bool_field(out, "assumed", 1, &cf);
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_dec_field(out, "calls_total", e.ncalls_total, &f);
    buf_bool_field(out, "calls_truncated", e.calls_truncated, &f);
    buf_key(out, "memory_writes", &f); buf_ch(out, '[');
    for (size_t i = 0; i < e.nwrites; ++i) {
        const EmuMemWrite *w = &e.writes[i];
        if (i) buf_ch(out, ',');
        buf_ch(out, '{'); int wf = 1;
        buf_dec_field(out, "step", w->step, &wf);
        buf_hex_field(out, "address", w->address, &wf);
        buf_dec_field(out, "size", w->size, &wf);
        buf_hex_field(out, "value", w->value, &wf);
        buf_key(out, "reason", &wf); buf_json_cstr(out, w->reason, strlen(w->reason));
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_dec_field(out, "memory_writes_total", e.nwrites_total, &f);
    buf_bool_field(out, "memory_writes_truncated", e.writes_truncated, &f);
    buf_key(out, "assumptions", &f); buf_ch(out, '[');
    for (size_t i = 0; i < e.nassumptions; ++i) {
        const EmuAssumption *a = &e.assumptions[i];
        if (i) buf_ch(out, ',');
        buf_ch(out, '{'); int af = 1;
        buf_dec_field(out, "step", a->step, &af);
        buf_key(out, "kind", &af); buf_json_cstr(out, a->kind, strlen(a->kind));
        if (a->api && a->api_len) {
            buf_key(out, "api", &af);
            buf_json_str(out, a->api, a->api_len);
        }
        buf_hex_field(out, "value", a->value, &af);
        buf_key(out, "detail", &af);
        buf_json_cstr(out, a->detail, strlen(a->detail));
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_dec_field(out, "assumptions_total", e.nassumptions_total, &f);
    buf_bool_field(out, "assumptions_truncated", e.assumptions_truncated, &f);
    buf_ch(out, '}');

    free(trace.data);
    cs_close(&h);
    for (int i = 0; i < e.ncow; ++i) free(e.cow_pages[i]);
    free(e.stack);
    free(e.heap);
    free(e.synth);
    free(e.imports);
    free(e.dyn_names);
    return AN_OK;
}
