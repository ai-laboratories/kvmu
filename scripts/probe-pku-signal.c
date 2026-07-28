// Can a signal still be DELIVERED while PKRU denies the key that tags the
// process's own memory, with an untagged alternate stack?
//
// kvmu's whole trap path assumes yes. If the kernel touches anything tagged
// while building the signal frame, it force-kills instead, and the handler
// never runs.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/syscall.h>

static int key;
static volatile int handled;

static unsigned rdpkru(void){unsigned a,d,c=0;__asm__ volatile("rdpkru":"=a"(a),"=d"(d):"c"(c));return a;}
static void wrpkru(unsigned v){__asm__ volatile("wrpkru"::"a"(v),"c"(0u),"d"(0u));}

static void handler(int sig, siginfo_t *si, void *uc) {
    wrpkru(0);                      // first thing, as kvmu's trampoline does
    handled = 1;
    _exit(0);
}

int main(int argc, char **argv) {
    int onstack = argc > 1 && !strcmp(argv[1], "onstack");

    key = syscall(SYS_pkey_alloc, 0, 0);
    if (key < 0) { perror("pkey_alloc"); return 1; }

    // Untagged alternate stack, as kvmu keeps it.
    size_t sz = 1 << 20;
    void *alt = mmap(NULL, sz, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_STACK, -1, 0);
    stack_t ss = { .ss_sp = alt, .ss_size = sz, .ss_flags = 0 };
    if (sigaltstack(&ss, NULL)) { perror("sigaltstack"); return 1; }

    struct sigaction sa = {0};
    sa.sa_sigaction = handler;
    sa.sa_flags = SA_SIGINFO | (onstack ? SA_ONSTACK : 0);
    sigaction(SIGSEGV, &sa, NULL);

    // Tag every private mapping we own, except the alt stack -- kvmu's shape.
    FILE *f = fopen("/proc/self/maps", "r");
    char line[512];
    int tagged = 0;
    while (fgets(line, sizeof line, f)) {
        unsigned long lo, hi; char perms[8], path[256] = "";
        if (sscanf(line, "%lx-%lx %7s %*s %*s %*s %255[^\n]", &lo, &hi, perms, path) < 3) continue;
        if ((void *)lo == alt) continue;
        if (strstr(path, "[vvar]") || strstr(path, "[vdso]") || strstr(path, "[vsyscall]")) continue;
        if (perms[0] != 'r' && perms[1] != 'w') continue;
        int prot = (perms[0]=='r'?PROT_READ:0)|(perms[1]=='w'?PROT_WRITE:0)|(perms[2]=='x'?PROT_EXEC:0);
        if (syscall(SYS_pkey_mprotect, lo, hi-lo, prot, key) == 0) tagged++;
    }
    fclose(f);

    // Deny the key, then fault. Everything below must not touch tagged memory.
    wrpkru(1u << (2*key));
    __asm__ volatile("hlt");        // privileged at CPL3 -> #GP -> SIGSEGV

    write(2, "NOT REACHED\n", 12);
    return 2;
}
