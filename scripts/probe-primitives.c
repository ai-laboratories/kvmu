// Probe: can unprivileged ring-3 userspace act as a hypervisor CPU core?
// Each test validates one primitive the direct-execution design depends on.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <ucontext.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <unistd.h>
#include <asm/prctl.h>

int arch_prctl(int code, unsigned long addr);

#ifndef ARCH_SET_CPUID
#define ARCH_SET_CPUID 0x1012
#endif
#ifndef PR_SET_SYSCALL_USER_DISPATCH
#define PR_SET_SYSCALL_USER_DISPATCH 59
#define PR_SYS_DISPATCH_OFF 0
#define PR_SYS_DISPATCH_ON  1
#endif

static volatile int trapped;
static volatile unsigned long trap_rip;
static volatile int trap_sig;
static unsigned char *code;
// Length of the *faulting* instruction, not of the whole test sequence: the
// handler must resume exactly one instruction later.
static int skip_len;
static volatile char *sud_selector;

#define SYSCALL_DISPATCH_FILTER_ALLOW 0
#define SYSCALL_DISPATCH_FILTER_BLOCK 1

static void handler(int sig, siginfo_t *si, void *uc) {
    ucontext_t *c = uc;
    // Re-allow syscalls immediately: under SUD the selector is still BLOCK here,
    // and anything we call (printf, etc.) would recurse straight back into SIGSYS.
    if (sud_selector) *sud_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    trapped++;
    trap_sig = sig;
    trap_rip = c->uc_mcontext.gregs[REG_RIP];
    // Emulate: we'd decode the faulting insn here. For the probe we just skip it
    // and inject a result, proving we can resume the guest after a trap.
    c->uc_mcontext.gregs[REG_RIP] += skip_len;
    c->uc_mcontext.gregs[REG_RAX] = 0x1234;
}

static void install(void) {
    struct sigaction sa = {0};
    sa.sa_sigaction = handler;
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGILL,  &sa, NULL);
    sigaction(SIGSYS,  &sa, NULL);
    sigaction(SIGBUS,  &sa, NULL);
    sigaction(SIGTRAP, &sa, NULL);
}

// Build a tiny function: <insn bytes> ; ret   and call it.
// `flen` is the length of the instruction expected to fault (defaults to the
// whole sequence when the sequence is a single instruction).
static long run_insn_f(const unsigned char *insn, int len, int flen, const char *name) {
    memset(code, 0xcc, 64);        // poison, so a bad resume is obvious
    memcpy(code, insn, len);
    code[len] = 0xc3; // ret
    skip_len = flen;
    trapped = 0;
    long (*fn)(void) = (long (*)(void))code;
    long r = fn();
    printf("  %-28s -> %s (sig=%d) rax=%#lx\n", name,
           trapped ? "TRAPPED" : "ran natively", trapped ? trap_sig : 0, r);
    return trapped;
}

static long run_insn(const unsigned char *insn, int len, const char *name) {
    return run_insn_f(insn, len, len, name);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    code = mmap(NULL, 4096, PROT_READ|PROT_WRITE|PROT_EXEC,
                MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (code == MAP_FAILED) { perror("mmap rwx"); return 1; }
    install();

    printf("[1] Privileged instructions executed from ring 3:\n");
    // These are the instructions a guest *kernel* runs that we must intercept.
    run_insn((unsigned char[]){0xf4}, 1, "hlt");
    run_insn((unsigned char[]){0x0f,0x20,0xd8}, 3, "mov %cr3,%rax");
    run_insn((unsigned char[]){0x0f,0x22,0xd8}, 3, "mov %rax,%cr3");
    run_insn((unsigned char[]){0x0f,0x32}, 2, "rdmsr");
    run_insn((unsigned char[]){0x0f,0x30}, 2, "wrmsr");
    run_insn((unsigned char[]){0xfa}, 1, "cli");
    run_insn((unsigned char[]){0xfb}, 1, "sti");
    run_insn((unsigned char[]){0x0f,0x01,0xf8}, 3, "swapgs");
    run_insn((unsigned char[]){0xec}, 1, "in %dx,%al");
    run_insn((unsigned char[]){0xee}, 1, "out %al,%dx");
    run_insn((unsigned char[]){0x0f,0x01,0x15,0,0,0,0}, 7, "lgdt (rip)");
    run_insn((unsigned char[]){0x0f,0x09}, 2, "wbinvd");
    run_insn((unsigned char[]){0x0f,0x01,0x39}, 3, "invlpg (rcx)");

    printf("\n[2] Non-privileged but semantically host-revealing:\n");
    run_insn((unsigned char[]){0x0f,0x31}, 2, "rdtsc");
    // CPUID normally runs natively -- which would leak the *host* CPU model to
    // the guest. Intel CPUID faulting lets us intercept it from ring 3.
    unsigned char cpuid_seq[] = {0x31,0xc0,0x0f,0xa2}; // xor %eax,%eax; cpuid
    run_insn(cpuid_seq, 4, "cpuid (faulting OFF)");

    int cf = arch_prctl(ARCH_SET_CPUID, 0);
    printf("  arch_prctl(ARCH_SET_CPUID, 0) = %d %s\n", cf,
           cf == 0 ? "-> CPUID faulting ENABLED" : "-> unsupported");
    if (cf == 0) {
        // The sequence is 4 bytes but only the trailing 2-byte cpuid faults.
        run_insn_f(cpuid_seq, 4, 2, "cpuid (faulting ON)");
        arch_prctl(ARCH_SET_CPUID, 1);
    }

    printf("\n[3] Syscall User Dispatch (trapping guest-userspace syscalls):\n");
    static volatile char selector;
    selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    // offset/length describe a PC range that is always allowed. We pass 0/0 so
    // that nothing is exempt and the selector alone gates every syscall.
    long r = prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON,
                   0, 0, &selector);
    if (r != 0) { printf("  SUD unsupported (%ld)\n", r); }
    else {
        printf("  SUD enabled, selector-gated (0=ALLOW, 1=BLOCK)\n");
        sud_selector = &selector;          // handler flips this back to ALLOW
        unsigned char sc[] = {0x0f,0x05};  // syscall
        memset(code, 0xcc, 64);
        memcpy(code, sc, 2); code[2] = 0xc3;
        skip_len = 0;  // syscall already advanced RIP; SIGSYS is a trap
        trapped = 0;
        long (*fn)(void) = (long (*)(void))code;
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;  // guest-mode: trap syscalls
        fn();
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;  // host-mode: syscalls allowed
        sud_selector = NULL;
        printf("  %-28s -> %s (sig=%d)\n", "syscall under SUD BLOCK",
               trapped ? "TRAPPED" : "ran natively", trapped ? trap_sig : 0);
        prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
    }

    printf("\n[4] Address-space limits (where guest kernel VAs could live):\n");
    printf("  host VA bits available to userspace:\n");
    unsigned long hints[] = {0x0000100000000000UL, 0x0000700000000000UL,
                             0x0001000000000000UL, 0x00ff000000000000UL};
    for (unsigned i = 0; i < 4; i++) {
        void *p = mmap((void*)hints[i], 4096, PROT_READ|PROT_WRITE,
                       MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE, -1, 0);
        printf("    hint %#018lx -> %s\n", hints[i],
               p == MAP_FAILED ? "FAILED" : (p == (void*)hints[i] ? "OK" : "moved"));
        if (p != MAP_FAILED) munmap(p, 4096);
    }
    return 0;
}
