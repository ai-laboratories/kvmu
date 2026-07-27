// Isolate exactly which part of segment-base rebasing fails.
//
// Two hazards this test has to respect:
//  * the signal handler runs with the *guest* FS base still loaded, so it must
//    restore FS before touching anything in libc (TLS lives in FS). Globals are
//    reached RIP-relative, so reading `host_fs` is safe.
//  * results must be captured into locals before printf, since C does not
//    sequence a call in the ternary condition before the argument expressions.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <signal.h>
#include <setjmp.h>
#include <sys/mman.h>

static sigjmp_buf jb;
static uint64_t host_fs;

static inline uint64_t rdfsbase(void){ uint64_t v; asm volatile("rdfsbase %0":"=r"(v)); return v; }
static inline void wrfsbase(uint64_t v){ asm volatile("wrfsbase %0"::"r"(v)); }

static void onsegv(int s) {
    // FIRST: get a sane FS back, or siglongjmp's TLS access faults again.
    asm volatile("wrfsbase %0" :: "r"(host_fs));
    siglongjmp(jb, 1);
}

// Read *(fsbase + off) via an FS-prefixed access. Returns 1 on success.
static int fs_read(uint64_t fsbase, uint64_t off, uint64_t *out) {
    if (sigsetjmp(jb, 1) == 0) {
        uint64_t v;
        wrfsbase(fsbase);
        asm volatile("movq %%fs:(%1), %0" : "=r"(v) : "r"(off) : "memory");
        wrfsbase(host_fs);
        *out = v;
        return 1;
    }
    wrfsbase(host_fs);
    return 0;
}

#define MAGIC 0xfeedfacecafebeefUL

static void try(const char *label, uint64_t base, uint64_t off) {
    uint64_t got = 0;
    int ok = fs_read(base, off, &got);          // call first...
    if (!ok) { printf("%-46s : FAULT\n", label); return; }
    printf("%-46s : ok  %#018lx %s\n", label, got,
           got == MAGIC ? "CORRECT" : "WRONG");  // ...then read `got`
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    struct sigaction sa = {0};
    sa.sa_handler = onsegv;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
    host_fs = rdfsbase();

    void *p = mmap(NULL, 4096, PROT_READ|PROT_WRITE,
                   MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    *(volatile uint64_t *)p = MAGIC;
    uint64_t P = (uint64_t)p;
    printf("target page %#018lx  magic %#lx\n\n", P, MAGIC);

    char buf[96];

    // 1. Baseline: is the FS base added at all?
    try("[1] FS=page,          off=0", P, 0);

    // 2. Split across base and offset.
    try("[2] FS=page-0x1000,   off=0x1000", P - 0x1000, 0x1000);

    // 3. THE CASE THAT MATTERS: huge base + kernel-half offset wrapping mod 2^64
    //    back onto the page.
    uint64_t koff = 0xffff888000000000UL;
    snprintf(buf, sizeof buf, "[3] wrap: FS=%#lx, off=kernelhalf", P - koff);
    try(buf, P - koff, koff);

    // 4. Offset canonical & low, base huge but non-wrapping.
    try("[4] FS=0x0000800000000000, off=page-that", 0x0000800000000000UL,
        P - 0x0000800000000000UL);

    // 5. Base itself in the kernel half (expected to fault).
    try("[5] FS=kernel-half,   off=0", 0xffff888000000000UL, 0);

    printf("\nhost FS base intact after all tests: %s\n",
           rdfsbase() == host_fs ? "yes" : "NO");
    return 0;
}
