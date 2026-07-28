// Does a thread inherit PKRU from the thread that created it?
//
// If it does, PKU isolation needs no signal-frame surgery: allocate the key and
// open it before the VMM spawns any threads, and every later thread starts open.
#define _GNU_SOURCE
#include <stdio.h>
#include <pthread.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <sys/mman.h>

static unsigned rdpkru(void) {
    unsigned eax, edx, ecx = 0;
    __asm__ volatile("rdpkru" : "=a"(eax), "=d"(edx) : "c"(ecx));
    return eax;
}
static void wrpkru(unsigned v) {
    __asm__ volatile("wrpkru" :: "a"(v), "c"(0u), "d"(0u));
}

static void *child(void *arg) {
    printf("  child thread   PKRU = 0x%08x  (%s)\n", rdpkru(), (char *)arg);
    return NULL;
}

int main(void) {
    printf("main at start    PKRU = 0x%08x\n", rdpkru());

    pthread_t t;
    pthread_create(&t, NULL, child, "created BEFORE pkey_alloc");
    pthread_join(t, NULL);

    int key = syscall(SYS_pkey_alloc, 0, 0);
    if (key < 0) { perror("pkey_alloc"); return 1; }
    printf("pkey_alloc -> %d\n", key);
    printf("main after alloc PKRU = 0x%08x\n", rdpkru());

    pthread_create(&t, NULL, child, "created AFTER pkey_alloc");
    pthread_join(t, NULL);

    // And explicitly: fully-open PKRU, then a new thread.
    wrpkru(0);
    printf("main forced open PKRU = 0x%08x\n", rdpkru());
    pthread_create(&t, NULL, child, "created after wrpkru(0)");
    pthread_join(t, NULL);

    // The claim that matters: can that thread touch a tagged page?
    char *p = mmap(NULL, 4096, PROT_READ|PROT_WRITE,
                   MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    *p = 42;
    if (syscall(SYS_pkey_mprotect, p, 4096, PROT_READ|PROT_WRITE, key)) {
        perror("pkey_mprotect"); return 1;
    }
    void *touch(void *a) {
        printf("  child thread   PKRU = 0x%08x, tagged page reads %d\n",
               rdpkru(), *(char *)a);
        return NULL;
    }
    pthread_create(&t, NULL, touch, p);
    pthread_join(t, NULL);
    printf("survived: a thread created after arming can touch tagged memory\n");
    return 0;
}
