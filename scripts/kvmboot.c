// kvmboot -- a minimal, Firecracker-compatible KVM loader with tracing.
//
// Why this exists: Firecracker reports a triple fault as a bare
// "KVM_EXIT_SHUTDOWN" with no register state, which is useless for debugging a
// kernel that dies before it can print anything. This harness reproduces
// Firecracker's exact boot environment (same GDT/IDT/page-table addresses, same
// zero page, same register values) but dumps full vCPU state on any exit, and
// can single-step with a ring buffer of the last N instruction pointers.
//
// It deliberately implements only the LinuxBoot (64-bit) protocol, which is the
// one Firecracker uses for an ELF vmlinux with no PVH note.
//
//   gcc -O2 -o kvmboot scripts/kvmboot.c
//   ./kvmboot vmlinux [-t]        # -t = single-step trace
//
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/kvm.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

// --- Firecracker's x86_64 memory layout (arch/x86_64/layout.rs) -------------
#define BOOT_GDT_OFFSET 0x500
#define BOOT_IDT_OFFSET 0x520
#define ZERO_PAGE_START 0x7000
#define BOOT_STACK_POINTER 0x8ff0
#define PML4_START 0x9000
#define PDPTE_START 0xa000
#define PDE_START 0xb000
#define CMDLINE_START 0x20000
#define EBDA_START 0x9fc00
#define HIMEM_START 0x100000

#define MEM_SIZE (512ull << 20)

#define TRACE_RING 256

static int vmfd, vcpufd;
static uint8_t *ram;

static void die(const char *m) {
  fprintf(stderr, "kvmboot: %s: %s\n", m, strerror(errno));
  exit(1);
}

static void *gpa(uint64_t addr) { return ram + addr; }

static void w8(uint64_t a, uint8_t v) { *(uint8_t *)gpa(a) = v; }
static void w16(uint64_t a, uint16_t v) { memcpy(gpa(a), &v, 2); }
static void w32(uint64_t a, uint32_t v) { memcpy(gpa(a), &v, 4); }
static void w64(uint64_t a, uint64_t v) { memcpy(gpa(a), &v, 8); }

// --- ELF loading ------------------------------------------------------------
// Load PT_LOAD segments at their *physical* addresses, exactly as
// linux-loader's elf.rs does. Returns the ELF entry point.
static uint64_t load_elf(const char *path) {
  int fd = open(path, O_RDONLY);
  if (fd < 0) die("open kernel");
  struct stat st;
  fstat(fd, &st);
  uint8_t *f = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
  if (f == MAP_FAILED) die("mmap kernel");

  Elf64_Ehdr *eh = (Elf64_Ehdr *)f;
  if (memcmp(eh->e_ident, ELFMAG, 4)) {
    fprintf(stderr, "kvmboot: not an ELF file\n");
    exit(1);
  }
  Elf64_Phdr *ph = (Elf64_Phdr *)(f + eh->e_phoff);
  for (int i = 0; i < eh->e_phnum; i++) {
    if (ph[i].p_type != PT_LOAD) continue;
    if (ph[i].p_paddr + ph[i].p_memsz > MEM_SIZE) {
      fprintf(stderr, "kvmboot: segment %d beyond guest RAM\n", i);
      exit(1);
    }
    memcpy(gpa(ph[i].p_paddr), f + ph[i].p_offset, ph[i].p_filesz);
    memset(gpa(ph[i].p_paddr + ph[i].p_filesz), 0,
           ph[i].p_memsz - ph[i].p_filesz);
    printf("  LOAD paddr=0x%llx vaddr=0x%llx filesz=0x%llx memsz=0x%llx\n",
           (unsigned long long)ph[i].p_paddr, (unsigned long long)ph[i].p_vaddr,
           (unsigned long long)ph[i].p_filesz,
           (unsigned long long)ph[i].p_memsz);
  }
  uint64_t entry = eh->e_entry;
  munmap(f, st.st_size);
  close(fd);
  return entry;
}

// --- boot_params (the "zero page") -----------------------------------------
#define BP_E820_ENTRIES 0x1e8
#define BP_E820_TABLE 0x2d0
#define HDR_BOOT_FLAG 0x1fe
#define HDR_HEADER 0x202
#define HDR_TYPE_OF_LOADER 0x210
#define HDR_CMD_LINE_PTR 0x228
#define HDR_KERNEL_ALIGNMENT 0x230
#define HDR_CMDLINE_SIZE 0x238

static int e820_n;
static void e820_add(uint64_t addr, uint64_t size, uint32_t type) {
  uint64_t base = ZERO_PAGE_START + BP_E820_TABLE + (uint64_t)e820_n * 20;
  w64(base, addr);
  w64(base + 8, size);
  w32(base + 16, type);
  e820_n++;
  w8(ZERO_PAGE_START + BP_E820_ENTRIES, e820_n);
}

static void setup_zero_page(const char *cmdline) {
  memset(gpa(ZERO_PAGE_START), 0, 0x1000);
  strcpy((char *)gpa(CMDLINE_START), cmdline);

  w16(ZERO_PAGE_START + HDR_BOOT_FLAG, 0xaa55);
  w32(ZERO_PAGE_START + HDR_HEADER, 0x53726448);  // "HdrS"
  w8(ZERO_PAGE_START + HDR_TYPE_OF_LOADER, 0xff); // KERNEL_LOADER_OTHER
  w32(ZERO_PAGE_START + HDR_CMD_LINE_PTR, CMDLINE_START);
  w32(ZERO_PAGE_START + HDR_CMDLINE_SIZE, strlen(cmdline));
  w32(ZERO_PAGE_START + HDR_KERNEL_ALIGNMENT, 0x1000000);

  e820_add(0, EBDA_START, 1);
  e820_add(HIMEM_START, MEM_SIZE - HIMEM_START, 1);
}

// --- page tables: identity-map the first 1GB with 2MB pages -----------------
static void setup_page_tables(void) {
  w64(PML4_START, PDPTE_START | 0x03);
  w64(PDPTE_START, PDE_START | 0x03);
  for (uint64_t i = 0; i < 512; i++)
    w64(PDE_START + i * 8, (i << 21) | 0x83);
}

static uint64_t gdt_entry(uint16_t flags, uint32_t base, uint32_t limit) {
  return (((uint64_t)base & 0xff000000u) << (56 - 24)) |
         (((uint64_t)flags & 0x0000f0ffu) << 40) |
         (((uint64_t)limit & 0x000f0000u) << (48 - 16)) |
         (((uint64_t)base & 0x00ffffffu) << 16) | ((uint64_t)limit & 0x0000ffffu);
}

static void seg_from_gdt(struct kvm_segment *s, uint64_t e, uint8_t idx) {
  uint32_t base = (uint32_t)(((e >> 16) & 0xffffff) | (((e >> 56) & 0xff) << 24));
  uint32_t limit = (uint32_t)(((e >> 32) & 0xf0000) | (e & 0xffff));
  uint16_t flags = (uint16_t)((e >> 40) & 0xf0ff);
  s->base = base;
  s->limit = limit;
  s->selector = (uint16_t)(idx * 8);
  s->type = flags & 0xf;
  s->present = (flags >> 7) & 1;
  s->dpl = (flags >> 5) & 3;
  s->db = (flags >> 14) & 1;
  s->s = (flags >> 4) & 1;
  s->l = (flags >> 13) & 1;
  s->g = (flags >> 15) & 1;
  s->avl = (flags >> 12) & 1;
  s->unusable = s->present ? 0 : 1;
}

static void setup_sregs(void) {
  struct kvm_sregs sregs;
  if (ioctl(vcpufd, KVM_GET_SREGS, &sregs) < 0) die("KVM_GET_SREGS");

  uint64_t gdt[4] = {
      gdt_entry(0, 0, 0),            // null
      gdt_entry(0xa09b, 0, 0xfffff), // code, 64-bit
      gdt_entry(0xc093, 0, 0xfffff), // data
      gdt_entry(0x808b, 0, 0xfffff), // TSS
  };
  for (int i = 0; i < 4; i++) w64(BOOT_GDT_OFFSET + i * 8, gdt[i]);
  w64(BOOT_IDT_OFFSET, 0);

  sregs.gdt.base = BOOT_GDT_OFFSET;
  sregs.gdt.limit = sizeof(gdt) - 1;
  sregs.idt.base = BOOT_IDT_OFFSET;
  sregs.idt.limit = 8 - 1;

  seg_from_gdt(&sregs.cs, gdt[1], 1);
  seg_from_gdt(&sregs.ds, gdt[2], 2);
  seg_from_gdt(&sregs.es, gdt[2], 2);
  seg_from_gdt(&sregs.fs, gdt[2], 2);
  seg_from_gdt(&sregs.gs, gdt[2], 2);
  seg_from_gdt(&sregs.ss, gdt[2], 2);
  seg_from_gdt(&sregs.tr, gdt[3], 3);

  sregs.cr0 |= 0x1;            // PE
  sregs.efer |= 0x100 | 0x400; // LME | LMA
  sregs.cr3 = PML4_START;
  sregs.cr4 |= 0x20;           // PAE
  sregs.cr0 |= 0x80000000;     // PG

  if (ioctl(vcpufd, KVM_SET_SREGS, &sregs) < 0) die("KVM_SET_SREGS");
}

// --- state dump -------------------------------------------------------------
static void dump_state(void) {
  struct kvm_regs r;
  struct kvm_sregs s;
  if (ioctl(vcpufd, KVM_GET_REGS, &r) < 0) die("KVM_GET_REGS");
  if (ioctl(vcpufd, KVM_GET_SREGS, &s) < 0) die("KVM_GET_SREGS");
  printf("RIP=%016llx  RFLAGS=%016llx\n", (unsigned long long)r.rip,
         (unsigned long long)r.rflags);
  printf("RAX=%016llx RBX=%016llx RCX=%016llx RDX=%016llx\n",
         (unsigned long long)r.rax, (unsigned long long)r.rbx,
         (unsigned long long)r.rcx, (unsigned long long)r.rdx);
  printf("RSI=%016llx RDI=%016llx RSP=%016llx RBP=%016llx\n",
         (unsigned long long)r.rsi, (unsigned long long)r.rdi,
         (unsigned long long)r.rsp, (unsigned long long)r.rbp);
  printf("R8 =%016llx R9 =%016llx R10=%016llx R11=%016llx\n",
         (unsigned long long)r.r8, (unsigned long long)r.r9,
         (unsigned long long)r.r10, (unsigned long long)r.r11);
  printf("R12=%016llx R13=%016llx R14=%016llx R15=%016llx\n",
         (unsigned long long)r.r12, (unsigned long long)r.r13,
         (unsigned long long)r.r14, (unsigned long long)r.r15);
  printf("CR0=%016llx CR2=%016llx CR3=%016llx CR4=%016llx EFER=%016llx\n",
         (unsigned long long)s.cr0, (unsigned long long)s.cr2,
         (unsigned long long)s.cr3, (unsigned long long)s.cr4,
         (unsigned long long)s.efer);
  printf("CS=%04x base=%llx  IDT=%llx/%x  GDT=%llx/%x\n", s.cs.selector,
         (unsigned long long)s.cs.base, (unsigned long long)s.idt.base,
         s.idt.limit, (unsigned long long)s.gdt.base, s.gdt.limit);
}

int main(int argc, char **argv) {
  const char *kernel = NULL;
  const char *cmdline =
      "earlyprintk=ttyS0,keep console=ttyS0 reboot=k panic=1 pci=off";
  int trace = 0;
  uint64_t max_steps = 20000000;
  uint64_t trace_from = 0;

  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "-t")) trace = 1;
    else if (!strcmp(argv[i], "-c") && i + 1 < argc) cmdline = argv[++i];
    else if (!strcmp(argv[i], "-n") && i + 1 < argc) max_steps = strtoull(argv[++i], 0, 0);
    else if (!strcmp(argv[i], "-f") && i + 1 < argc) trace_from = strtoull(argv[++i], 0, 0);
    else kernel = argv[i];
  }
  if (!kernel) {
    fprintf(stderr, "usage: kvmboot <vmlinux> [-t] [-c cmdline] [-n steps] [-f addr]\n");
    return 1;
  }

  int kvm = open("/dev/kvm", O_RDWR | O_CLOEXEC);
  if (kvm < 0) die("open /dev/kvm");
  vmfd = ioctl(kvm, KVM_CREATE_VM, 0);
  if (vmfd < 0) die("KVM_CREATE_VM");

  // Firecracker sets these before creating the vCPU.
  ioctl(vmfd, KVM_SET_TSS_ADDR, 0xfffbd000);
  ioctl(vmfd, KVM_SET_IDENTITY_MAP_ADDR, &(uint64_t){0xfffbc000});
  if (ioctl(vmfd, KVM_CREATE_IRQCHIP) < 0) die("KVM_CREATE_IRQCHIP");
  struct kvm_pit_config pit = {.flags = KVM_PIT_SPEAKER_DUMMY};
  ioctl(vmfd, KVM_CREATE_PIT2, &pit);

  ram = mmap(NULL, MEM_SIZE, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  if (ram == MAP_FAILED) die("mmap RAM");
  struct kvm_userspace_memory_region region = {
      .slot = 0,
      .guest_phys_addr = 0,
      .memory_size = MEM_SIZE,
      .userspace_addr = (uint64_t)ram,
  };
  if (ioctl(vmfd, KVM_SET_USER_MEMORY_REGION, &region) < 0)
    die("KVM_SET_USER_MEMORY_REGION");

  printf("=== loading %s ===\n", kernel);
  uint64_t entry = load_elf(kernel);
  printf("  entry = 0x%llx\n", (unsigned long long)entry);
  setup_zero_page(cmdline);
  setup_page_tables();

  vcpufd = ioctl(vmfd, KVM_CREATE_VCPU, 0);
  if (vcpufd < 0) die("KVM_CREATE_VCPU");
  int mmap_size = ioctl(kvm, KVM_GET_VCPU_MMAP_SIZE, 0);
  struct kvm_run *run =
      mmap(NULL, mmap_size, PROT_READ | PROT_WRITE, MAP_SHARED, vcpufd, 0);
  if (run == MAP_FAILED) die("mmap kvm_run");

  // Pass through the host's supported CPUID, like a permissive VMM.
  struct {
    struct kvm_cpuid2 c;
    struct kvm_cpuid_entry2 e[128];
  } cpuid = {.c = {.nent = 128}};
  if (ioctl(kvm, KVM_GET_SUPPORTED_CPUID, &cpuid.c) < 0)
    die("KVM_GET_SUPPORTED_CPUID");
  if (ioctl(vcpufd, KVM_SET_CPUID2, &cpuid.c) < 0) die("KVM_SET_CPUID2");

  setup_sregs();

  struct kvm_regs regs = {0};
  regs.rflags = 0x2;
  regs.rip = entry;
  regs.rsp = BOOT_STACK_POINTER;
  regs.rbp = BOOT_STACK_POINTER;
  regs.rsi = ZERO_PAGE_START;
  if (ioctl(vcpufd, KVM_SET_REGS, &regs) < 0) die("KVM_SET_REGS");

  if (trace) {
    struct kvm_guest_debug dbg = {.control = KVM_GUESTDBG_ENABLE |
                                             KVM_GUESTDBG_SINGLESTEP};
    if (ioctl(vcpufd, KVM_SET_GUEST_DEBUG, &dbg) < 0)
      die("KVM_SET_GUEST_DEBUG");
  }

  uint64_t ring[TRACE_RING];
  int ring_n = 0;
  uint64_t steps = 0;
  int stepping = trace && trace_from == 0;

  printf("=== running ===\n");
  fflush(stdout);

  for (;;) {
    if (ioctl(vcpufd, KVM_RUN, 0) < 0) {
      if (errno == EINTR) continue;
      printf("\n!!! KVM_RUN failed: %s\n", strerror(errno));
      break;
    }

    if (run->exit_reason == KVM_EXIT_DEBUG) {
      struct kvm_regs r;
      ioctl(vcpufd, KVM_GET_REGS, &r);
      if (!stepping && trace_from && r.rip == trace_from) stepping = 1;
      if (stepping) {
        ring[ring_n % TRACE_RING] = r.rip;
        ring_n++;
      }
      if (++steps > max_steps) {
        printf("\n!!! step limit (%llu) reached\n",
               (unsigned long long)max_steps);
        break;
      }
      continue;
    }

    if (run->exit_reason == KVM_EXIT_IO) {
      uint8_t *p = (uint8_t *)run + run->io.data_offset;
      uint16_t port = run->io.port;
      if (run->io.direction == KVM_EXIT_IO_OUT) {
        if (port == 0x3f8) {
          for (uint32_t i = 0; i < run->io.count; i++) {
            fputc(p[i], stdout);
            fflush(stdout);
          }
        }
        // Everything else (UART config, 0x80 POST, i8042) is swallowed.
      } else {
        // 0x3fd = LSR: report "transmitter empty" so the kernel never spins.
        for (uint32_t i = 0; i < run->io.count * run->io.size; i++)
          p[i] = (port == 0x3fd) ? 0x60 : 0x00;
      }
      continue;
    }

    printf("\n=== exit_reason = %u ", run->exit_reason);
    switch (run->exit_reason) {
      case KVM_EXIT_SHUTDOWN: printf("(SHUTDOWN / triple fault)\n"); break;
      case KVM_EXIT_HLT: printf("(HLT)\n"); break;
      case KVM_EXIT_MMIO:
        printf("(MMIO %s gpa=0x%llx len=%u)\n", run->mmio.is_write ? "W" : "R",
               (unsigned long long)run->mmio.phys_addr, run->mmio.len);
        break;
      case KVM_EXIT_INTERNAL_ERROR:
        printf("(INTERNAL_ERROR suberror=%u)\n", run->internal.suberror);
        break;
      case KVM_EXIT_FAIL_ENTRY:
        printf("(FAIL_ENTRY reason=0x%llx)\n",
               (unsigned long long)run->fail_entry.hardware_entry_failure_reason);
        break;
      default: printf("\n");
    }
    break;
  }

  printf("\n=== final vCPU state (after %llu steps) ===\n",
         (unsigned long long)steps);
  dump_state();

  if (trace && ring_n) {
    int n = ring_n < TRACE_RING ? ring_n : TRACE_RING;
    printf("\n=== last %d RIPs (oldest first) ===\n", n);
    for (int i = 0; i < n; i++) {
      int idx = (ring_n - n + i) % TRACE_RING;
      printf("TRACE %d %llx\n", ring_n - n + i, (unsigned long long)ring[idx]);
    }
  }
  return 0;
}
