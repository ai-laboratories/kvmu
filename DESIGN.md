# kvmu — running Firecracker without `/dev/kvm`

## Goal

Run an unmodified Firecracker microVM inside an ordinary cloud VM that has
**no bare-metal access and no nested virtualisation**. Concretely:

```
bare metal
└── KVM VM              (nested virt OFF, no /dev/kvm inside)
    └── kvmu            (unprivileged userspace "KVM")
        └── Firecracker (unmodified)
            └── microVM (Linux, fully booted)
```

## Status

**Not done, but the end-to-end path is open: an unmodified Firecracker now runs
on kvmu and boots a guest into kernel C code.** It gets through its whole
startup, starts the microVM, and the guest reaches `x86_64_start_kernel` --
demand-paging through the shadow MMU and handling its own page faults through
kvmu's exception reflection. It then halts in early FPU init; PROGRESS.md §6 has
the exact state and the next step.

The vCPU is functionally complete enough to run a guest
kernel — it executes natively, pages through a shadow MMU, emulates MMIO,
reflects exceptions into the guest's own IDT, takes asynchronous interrupts, and
gives the guest the real GS base. The guest kernel itself boots to PID 1 under
real KVM. What is missing is the machine around the vCPU: the interrupt
translation layer that lets the real Firecracker binary drive it. The vCPU, the
entire irqchip (LAPIC, PIT, 8259 PIC, I/O APIC) and the KVM object model all
work, the last of these checked against Firecracker v1.13.1's actual source. Section [Roadmap](#roadmap) is explicit about what remains. Nothing in
this document is aspirational unless labelled so — every measurement below was
taken on the machines described.

| Layer | State |
|---|---|
| Direct execution of guest code on the real CPU | **working** |
| Trap-and-emulate of privileged instructions | **working** (13 instructions) |
| Synthetic CPUID (guest cannot see host CPU) | **working** |
| Port I/O with KVM's exit/completion protocol | **working** |
| Guest-userspace syscall interception | **primitive validated**, not wired in |
| Guest physical memory (GPA→HVA slots) | **working** |
| Baseline guest kernel built + booted under Firecracker | **working** (reference point) |
| Low-half guest kernel relocation | **working** — boots to PID 1 with PIE userspace |
| Shadow MMU (guest paging) | **working** — walker + `mmap` shadowing, proven under direct execution |
| MMIO exits (load/store decode + completion) | **working** — `mov`/`movzx`/`movsx` |
| Exception reflection into guest IDT + `iret` | **working** |
| Interrupt injection (incl. async kick) | **working** |
| Segment bases (`%gs`, `swapgs`) | **working** — real hardware GS base |
| Local APIC (registers, timer, EOI), in-kernel | **working** |
| PIT (8254) + 8259 PIC pair, in-kernel | **working** |
| I/O APIC, in-kernel | **working** |
| KVM object model + capability gate | **working** — measured against Firecracker's source |
| `kvm-bindings` translation + `[patch]` crate | **working** — FC starts a microVM on kvmu |
| Guest boot past early FPU init | **blocked** — see PROGRESS.md §6 |

## The measured baseline

A KVM VM was created on bare metal with nested virtualisation explicitly
disabled (`-cpu host,-vmx,-svm`), reproducing a standard non-nested cloud
instance:

```
Ubuntu 24.04.4 LTS, kernel 6.8.0-136-generic
systemd-detect-virt : kvm
vmx / svm in cpuinfo: (none)
/dev/kvm            : No such file or directory
kvm modules loaded  : 0
```

Inside it, Firecracker v1.13.1 accepts its entire configuration and then fails at
exactly one point:

```
PUT /boot-source     204 No Content
PUT /drives/rootfs   204 No Content
PUT /machine-config  204 No Content
PUT /actions {"action_type":"InstanceStart"}
  → 400: Start microvm error: Kvm error:
    Error creating KVM object: No such file or directory (os error 2)
```

That single `open("/dev/kvm")` is the whole problem. Firecracker's demands
beyond it are modest and were enumerated from its source (v1.13.1, commit
`c1490c7`):

* **14 required capabilities**: `IRQCHIP`, `IOEVENTFD`, `IRQFD`, `USER_MEMORY`,
  `SET_TSS_ADDR`, `PIT2`, `PIT_STATE2`, `ADJUST_CLOCK`, `DEBUGREGS`, `MP_STATE`,
  `VCPU_EVENTS`, `XCRS`, `XSAVE`, `EXT_CPUID`
* **~45 distinct ioctls**
* **exit types actually handled in the run loop**: `MmioRead`, `MmioWrite`,
  `IoIn`, `IoOut`, `Debug`, `SystemEvent`, plus error variants. Notably `Hlt` and
  `Shutdown` are treated as *errors* — real KVM parks a halted vCPU internally,
  so kvmu must too.

One detail sharply reduces scope: Firecracker enters the guest **already in
64-bit long mode** with paging enabled, jumping straight to the vmlinux 64-bit
entry point with page tables it built at `0x9000`/`0xa000`/`0xb000`. There is no
real mode, no BIOS, no option ROMs, no 16-bit or 32-bit bring-up to emulate.
Legacy port I/O is limited to a 8250 UART at `0x3f8` and an i8042 at `0x60`.

## Why the obvious approaches don't work

**Emulate the CPU in software (QEMU TCG, Bochs).** Correct but ~10–20× slower,
and it doesn't provide `/dev/kvm` — it *replaces* Firecracker rather than
carrying it.

**Serve `/dev/kvm` from userspace via CUSE.** Structurally impossible, and this
was verified against the kernel source rather than assumed. `fs/fuse/cuse.c`
defines `cuse_frontend_fops` with `read_iter`, `write_iter`, `open`, `release`,
`unlocked_ioctl`, `compat_ioctl`, `poll`, `llseek` — and **no `.mmap`**.
Firecracker must `mmap` the vCPU fd to reach the shared `kvm_run` structure.
Separately, CUSE cannot return file descriptors from an ioctl, and
`KVM_CREATE_VM`/`KVM_CREATE_VCPU` both do exactly that.

**Nested VMX under an emulator.** Works in principle (Bochs emulates VMX) but is
slow enough to be useless.

## Architecture: direct execution

The guest ISA and the host ISA are both x86-64. So don't interpret guest
instructions — **let the real CPU run them, in ring 3**, and intercept only what
the hardware refuses to execute there. This is the design principle: use as much
of the underlying machine as the hardware will allow, and emulate only the
irreducible remainder. The outer hypervisor keeps doing the heavy lifting — guest
instructions are real instructions, and our page-table edits become real MMU work
handled by the outer EPT.

Everything the guest does falls into one of four buckets:

| Guest action | Host mechanism | Signal |
|---|---|---|
| `hlt`, `in`/`out`, `mov %cr*`, `rd/wrmsr`, `cli`/`sti`, `swapgs`, `lgdt`, `invlpg`, `wbinvd` | #GP at CPL 3 | `SIGSEGV` |
| `cpuid` | Intel CPUID faulting (`arch_prctl(ARCH_SET_CPUID, 0)`) | `SIGSEGV` |
| guest-userspace `syscall` | Syscall User Dispatch | `SIGSYS` |
| access to an unmapped guest page | host page fault | `SIGSEGV` |
| *everything else* | **executes natively** | — |

All four mechanisms were measured working from unprivileged userspace — with no
kernel module, no `/dev/kvm`, and no nested-virt flag — both on bare metal and
inside the non-nested VM. All 13 privileged instructions trapped and resumed
cleanly; CPUID faulting was available in both environments.

### Entering and leaving the guest

`run()` saves host state with `getcontext`, then enters the guest. A trap lands
in the signal handler with the guest's full register file in the `ucontext`, and
we either:

* **emulate and resume** — patch the `ucontext`, return, and `sigreturn` puts the
  guest back with no VMM involvement; or
* **exit to the VMM** — redirect the `ucontext` to a trampoline on the host
  stack, which returns us to `run()`. This is the software equivalent of a VM
  exit.

Two hard-won details are load-bearing here, both found by having the code fail:

* **glibc's `setcontext` cannot be used to enter a guest.** It restores only the
  registers the C ABI cares about and deliberately zeroes RAX to return 0 (it
  also skips RFLAGS, R10, R11). Entering a guest that way silently discards
  register state — in particular the value the VMM just supplied to complete an
  `in`. Guest entry restores the *complete* register file in hand-written asm.
* **`SIGSYS` from Syscall User Dispatch is a trap, not a fault.** The `syscall`
  instruction has already advanced RIP (the return address is in RCX), so the
  handler must *not* skip forward. The `SIGSEGV` privileged-instruction path is
  the opposite: RIP still points at the faulting instruction. Getting this
  backwards jumps into the middle of the next instruction.

### Measured performance

The demo runs 200M iterations of a 4-instruction loop, then a short sequence of
privileged instructions:

| | bare metal | inside non-nested VM |
|---|---|---|
| guest instructions executed | ~800,000,000 | ~800,000,000 |
| instructions emulated | 8 | 8 |
| wall clock | 59.7 ms | 107 ms |
| effective rate | 13.4 G insn/s | 7.45 G insn/s |

13.4 G insn/s is ≈2.9 IPC on this CPU — i.e. genuinely native speed, because the
loop *is* running natively. A software interpreter would pay a dispatch for every
one of those 800M instructions.

This number is honest about what it measures and no more: a compute-bound loop
touching no unmapped memory and taking no interrupts. It establishes that the
execution core is not the bottleneck. It says nothing yet about MMU-heavy or
interrupt-heavy workloads, which is where the remaining risk lives.

## The shadow MMU (was: the critical gap)

**Resolved.** `crates/kvmu/src/mmu.rs` implements it and
`crates/kvmu/tests/shadow_paging.rs` proves it with real guest code executing on
the real CPU under demand paging. Neither option 1 nor option 2 below was
needed — the low-half kernel port made a third possibility available, and it is
strictly better than both:

**Identity shadowing, GVA == HVA.** Once every address the guest can name is one
host userspace can map, shadowing a page is just
`mmap(gva, size, prot, MAP_FIXED|MAP_SHARED, guest_ram_fd, gpa)`. Guest code
dereferences its own pointers with no rewriting, no `AND` per operand, no TLB
lookup, and no address-space switch. The cost is one `SIGSEGV` plus a page-table
walk per *miss*, and zero on a hit.

Two properties fell out of that which are worth keeping:

* **Invalidation needs no bookkeeping.** `invlpg` maps `PROT_NONE` over one page;
  a CR3 write maps `PROT_NONE` over the entire window in a single syscall. Both
  are idempotent, so correctness does not depend on tracking what is mapped —
  which matters because the fill path runs inside a signal handler, where
  touching the host heap risks deadlocking on another thread's `malloc` lock.
* **The access type comes free.** `uc_mcontext.gregs[REG_ERR]` already holds the
  hardware page-fault error code, so read/write/fetch never has to be recovered
  by decoding the faulting instruction.

The requirement this imposes upstream: guest RAM must be **file-backed and
shared** (a `memfd`), since a private anonymous mapping cannot be aliased at a
second address.

The original analysis is kept below because it explains why the low-half port
was worth the effort.

### The problem it solved

A guest Linux kernel runs at high-half virtual addresses (`0xffff8880_00000000`
and up). Host userspace cannot map there. This was measured, not assumed:

```
mmap hint 0x0000100000000000  -> OK
mmap hint 0x0000700000000000  -> OK
mmap hint 0x0001000000000000  -> FAILED     (2^48)
mmap hint 0x00ff000000000000  -> FAILED
```

Both the bare-metal box and the VM report 48-bit virtual addressing, so guest
kernel addresses simply have nowhere to live in our address space. There are two
ways out:

1. **Split address spaces (SKAS).** Guest kernel and guest userspace get separate
   host address spaces, so a rebased kernel range and the guest user range never
   coexist and cannot collide. Guest kernel VAs are mapped at
   `guest_va & 0x0000_7fff_ffff_ffff`. This costs one `AND` per guest-kernel
   memory operand, which means rewriting memory operands during translation.
2. **Software MMU with a TLB cache** (what QEMU TCG does). ~5 extra instructions
   per memory access, no address-space games, and it works everywhere.

An LA57 (5-level paging) host would allow a collision-free rebase with no split,
but neither test machine has `la57`, and it cannot be assumed in cloud VMs.

Relocating the guest kernel into the low half removed the dilemma entirely: with
no high-half addresses left to place, there is nothing to split and nothing to
rewrite.

### Rejected: segment-base rebasing

In 64-bit mode the FS/GS base is still added to the effective address, and that
addition wraps mod 2^64. If `FS_base = 0x0000_8000_0000_0000`, then an
FS-prefixed access to `0xffff8880_12345678` should land on `0x0000_0880_12345678`
— translating a guest kernel pointer for the price of a **one-byte instruction
prefix**, with no scratch register and no flag clobber. That would have been the
difference between a viable fast path and a software TLB.

It does not work. Measured:

```
[1] FS=page,        off=0                 : ok  CORRECT   <- base IS added
[2] FS=page-0x1000, off=0x1000            : ok  CORRECT
[3] wrap: FS=huge,  off=kernel-half       : FAULT
[4] FS=0x8000_0000_0000, off=kernel-half  : FAULT
[5] FS=kernel-half, off=0                 : FAULT
```

Segment-base addition works, but **any effective address in the kernel half
faults regardless of the base** — the hardware will not wrap a high-half EA down
into the low half. Guest kernel pointers therefore need real instruction
rewriting, not an addressing trick. (`scripts/probe-segrebase.c` reproduces this.)

A second lesson from that experiment, relevant to any FS-base scheme: the signal
handler runs with the *guest* FS base still loaded, so it must restore FS via
RIP-relative asm before touching anything in libc, or the TLS access in the
handler double-faults.

## Chosen route: a low-half guest kernel

Given that translation cannot be made free, the cheapest route to a booted
microVM is to remove the need for it: **build the guest kernel so its addresses
are already in the low half**, where host userspace can map them. The guest
kernel then executes natively in ring 3 with no binary translation at all.

This is a mild constraint in practice — Firecracker already requires an
uncompressed `vmlinux` built with a specific config, so users build their guest
kernel anyway.

Target layout, everything below 2^47 and sized for a microVM rather than a
64TB-of-RAM server:

| region | stock | kvmu | PGD slot |
|---|---|---|---|
| kernel text (`__START_KERNEL_map`) | `0xffffffff80000000` | `0x0000_0000_4000_0000` (1GB) | 0 |
| modules | `0xffffffffc0000000` | `0x0000_0000_6000_0000` – `0x8000_0000` | 0 |
| fixmap (`FIXADDR_TOP`) | `0xffffffffff7ff000` | `0x0000_0000_bf7f_f000` | 0 |
| cpu_entry_area | `0xfffffe0000000000` | `0x0000_0000_c000_0000` (3–4GB) | 0 |
| guest user (`TASK_SIZE`) | `0x00007ffffffff000` | `0x80_0000_0000` – `0x0000_0fff_ffff_f000` | 1–31 |
| direct map (`PAGE_OFFSET`) | `0xffff888000000000` | `0x0000_1000_0000_0000` (16TB) | 32 |
| vmalloc | `0xffffc90000000000` | `0x0000_2000_0000_0000` (32TB) | 64 |
| vmemmap | `0xffffea0000000000` | `0x0000_3000_0000_0000` (48TB) | 96 |
| vsyscall | `0xffffffffff600000` | *removed* | — |
| espfix | `0xffffff0000000000` | *removed* | — |

Kernel and userspace stay in **one** address space with a moved split point, so
`copy_from_user` keeps working by plain dereference — no SKAS split needed.

Everything on the kernel-text side is crammed into **PGD slot 0**, because
`-mcmodel=small` gives no alternative for text and the fixmap and cpu_entry_area
have to sit in PUD slots adjacent to it (that is where `head_64.S` statically
links `level2_fixmap_pgt`, and where `set_pte_vaddr()` needs a pre-existing PGD
entry). Slot 0 is then shared byte-for-byte by every process.

That is the reason guest userspace starts at **512GB** rather than 2GB: it must
begin at the first PGD slot *above* the kernel's. **This makes the guest
PIE-only** — a non-relocatable `ET_EXEC` linked at `0x400000` cannot be loaded at
all. Modern distributions build PIE by default (Alpine's entire userland is PIE,
which is what the validation initramfs uses), so this is tolerable, but it is a
real constraint on guest images.

It also promotes `mmap_min_addr` from hardening to a **correctness invariant**:
a user mapping below the floor lands in the shared `level3_kernel_pgt` and is
freed by `free_pgtables()` when that process exits, unmapping the kernel from
underneath itself. `cap_mmap_addr()` is patched so that not even `CAP_SYS_RAWIO`
can cross the floor.

### An assumption the port has to hunt down

Relocating is not a matter of editing constants. `arch/x86/include/asm/page_64.h`
converts a virtual address to a physical one like this:

```c
unsigned long y = x - __START_KERNEL_map;
/* use the carry flag to determine if x was < __START_KERNEL_map */
x = y + ((x > y) ? phys_base : (__START_KERNEL_map - PAGE_OFFSET));
```

That is a carry-flag trick which only distinguishes kernel-text addresses from
direct-map addresses because `__START_KERNEL_map` is a huge *negative* constant,
so the subtraction wraps. With a small positive base it silently returns wrong
physical addresses — no compile error, no warning, just corruption. It has to be
replaced with an explicit range test. Expect more of this class throughout early
boot, PTI, the fixmap, and the CPU entry area.

### The `-mcmodel` constraint

`__START_KERNEL_map` sits at exactly −2GB for a reason: x86-64 Linux is compiled
`-mcmodel=kernel`, which requires kernel text in the top 2GB so that 32-bit
sign-extended displacements reach it. The constant cannot simply be edited.

Placing kernel text at `0x40000000` (1GB) keeps it inside the low 2GB, which is
what **`-mcmodel=small`** requires — so the memory model changes with the layout.
Runtime pointers (direct map, vmalloc) live in registers and are unaffected by
the code model.

### Guest user/kernel isolation via PKU

Running both guest kernel and guest userspace in host ring 3 means the CPU's
U/S bit can no longer separate them: guest userspace could read guest kernel
memory. **Memory Protection Keys** solve this without an address-space switch —
`pku` and `ospke` are present on the test machine. Tag guest kernel pages with a
protection key and flip `PKRU` on guest-user entry and kernel entry: one
`wrpkru`, roughly 20 cycles, no page-table switch and no TLB flush.

This is a correctness-before-security ordering: first boot can run without PKU,
which is fine for bring-up and **not acceptable for untrusted guests**.

### What this route still needs

Removing binary translation does not remove the rest:

* shadow paging (guest page tables → host `mmap`)
* exception reflection into the guest IDT
* the irqchip and interrupt injection
* the KVM ioctl surface

### What it costs — measured, not estimated

A baseline Linux 6.1 was built with a Firecracker-validated config and **booted
under Firecracker on real KVM**, reaching the expected `mount_block_root` panic
with no rootfs. That is the reference. `kernel/lowhalf.sh` then applies the
relocation, and the first build surfaced exactly three failures:

**1. `head_64.S:577: attempt to move .org backwards`.** The statically built
`init_top_pgt` places PGD entries with `.org` at fixed slot indices:

| | stock | low-half |
|---|---|---|
| `L4_PAGE_OFFSET` = `l4_index(PAGE_OFFSET)` | 273 | 32 |
| `L4_START_KERNEL` = `l4_index(__START_KERNEL_map)` | 511 | **0** |

Kernel text at 1GB falls inside the first 512GB, so its PGD slot drops to 0 —
*below* the page-offset slot — and `.org` cannot rewind. This table only exists
under `CONFIG_PVH`; without it the top-level page table is zero-filled and built
at runtime, which relocates cleanly. Firecracker boots fine via the standard
Linux entry path.

Note the neighbouring `L3_START_KERNEL = pud_index(0x40000000)` = 1 relocates
correctly on its own: `level2_kernel_pgt` lands at PUD slot 1, covering 1–2GB,
which is exactly where text now lives.

**2. `code model 'small' not supported in the 32 bit mode`.** The 32-bit vDSO
inherits `KBUILD_CFLAGS`, and upstream filters only `-mcmodel=kernel` out of it
(`arch/x86/entry/vdso/Makefile`). Our `-mcmodel=small` survives the filter and
reaches `cc1 -m32`, which rejects it. Fixed by dropping `CONFIG_IA32_EMULATION`;
a 64-bit-only guest does not need it.

**3. `array subscript -1 is outside array bounds of 'struct inode[147810...]'`**
in `net/socket.c` — a warning, but the absurd bound is the compiler folding the
new layout constants, and it is the signature of exactly the kind of silent
arithmetic breakage this port has to watch for.

### The relocation itself works

With `CONFIG_PVH` and `CONFIG_IA32_EMULATION` off, the low-half kernel **builds**,
and the layout is genuinely baked into the image:

| | `_text` virtual | physical |
|---|---|---|
| baseline | `0xffffffff81000000` | `0x1000000` |
| low-half | `0x0000000041000000` | `0x1000000` |

A Linux kernel whose text and data lie entirely below 2^47 — the prerequisite for
executing it in host ring 3.

### Early boot assumes the kernel owns the *top* PGD slot

The first low-half image triple-faulted under Firecracker with **no serial
output at all**, i.e. inside `head_64.S`/`head64.c` before the early console.
`arch/x86/kernel/head64.c` hard-codes "the kernel lives in the last slot" in four
places:

| line | code | stock | low-half |
|---|---|---|---|
| 224 | `p4d[511] += load_delta` | 511 | slot 0 (LA57 only) |
| 229 | `pud[510/511] += load_delta` | 510 | **1** |
| 325 | `memset(early_top_pgt, 0, …*(PTRS_PER_PGD-1))` | keeps slot 511 | **wipes our kernel map** |
| 535 | `init_top_pgt[511] = early_top_pgt[511]` | 511 | copies the wrong slot |

The fatal one is subtler still. The kernel mapping is installed generically at
`pgd_index(__START_KERNEL_map)`, but the identity mapping is then installed at
`(physaddr >> PGDIR_SHIFT) % PTRS_PER_PGD`. Stock, those are slots 511 and 0 —
distinct. Low-half, kernel text at 1GB and the physical load address at 16MB are
*both* in the first 512GB, so both resolve to slot 0 and the identity mapping
silently overwrites the kernel mapping:

```c
p = pgd + pgd_index(__START_KERNEL_map);   /* slot 0 */
...
i = (physaddr >> PGDIR_SHIFT) % PTRS_PER_PGD;   /* also 0 */
pgd[i + 0] = (pgdval_t)pud + pgtable_flags;     /* clobbers it */
```

`kernel/lowhalf-head64.py` fixes all five sites by deriving indices from
`__START_KERNEL_map` (each reduces to the upstream constant on a stock layout).
For the shared-slot case it reuses `level3_kernel_pgt` instead of installing a
fresh PUD: identity needs PUD slot 0 and the kernel occupies PUD slot 1, so the
two coexist in one table. The duplicated `+1` entries upstream are explicitly
defensive against wraparound, so they are skipped when they would collide.

### Where it stands: it boots

The low-half kernel boots under unmodified Firecracker on real KVM all the way
to PID 1, with real PIE userspace running above 512GB. See PROGRESS.md §3 for
the captured serial log and §5 for the four bugs between "relocates" and
"boots" — in order: the stack-protector canary silently moving to `%fs` when the
code model changed, the fixmap's non-relocatable `VSYSCALL_ADDR`-derived base,
`CONFIG_EXPERT` gating the switches that were supposed to remove the vsyscall
page, and `KERNEL_PGD_BOUNDARY` assuming kernel text lives *above* the direct
map.

The debugging tool that made this tractable is `scripts/kvmboot.c`: Firecracker
surfaces a triple fault as a bare `KVM_EXIT_SHUTDOWN` with no register state, so
kvmboot reproduces Firecracker's boot environment exactly and dumps full vCPU
state plus a single-step RIP ring buffer on any exit. It located the first bug —
a `mov %fs:0x28,%rax` with `CR2=0x28` — in a single run.

This confirms the central bet of the design: **the guest kernel needs no binary
translation at all**, because after the port every kernel pointer it dereferences
is an address host userspace can map.

Either way, host page tables shadow guest page tables: on a host `SIGSEGV`, walk
the guest page tables and either `mmap` the corresponding page from the guest RAM
memfd or reflect a #PF into the guest's IDT. Guest `invlpg`/CR3 writes tear the
shadow down. This is classic shadow paging built entirely from `mmap` — no kernel
module required.

**The mechanism is now proven correct; its performance under a real boot is
not.** The 7.45 G insn/s figure was measured on flat-mapped code and says nothing
about MMU-heavy work. Each miss costs a signal delivery, a four-level walk and an
`mmap`; large-page fills (2MB/1GB) are handled in one `mmap`, which should absorb
most of the direct map. Measuring fills-per-second during an actual guest boot is
the next real number to get.

## Integrating with Firecracker

Three options, in descending order of practicality:

1. **In-process backend (recommended).** Firecracker talks to KVM through the
   `kvm-ioctls` crate. Supply an API-compatible crate backed by kvmu and swap it
   with a Cargo `[patch]` entry. No ioctl overhead at all — direct calls.
   Firecracker's *source* is unmodified; it just needs recompiling.
2. **seccomp user-notify.** Intercept `openat("/dev/kvm")` and `ioctl` with
   `SECCOMP_USER_NOTIF`, injecting fds via `SECCOMP_IOCTL_NOTIF_ADDFD`. Works on
   a genuinely unmodified binary. The neat trick: return a **memfd** for
   `KVM_CREATE_VCPU`, so the guest's `mmap` of `kvm_run` is served by the kernel
   natively while ioctls on that fd are still intercepted. Firecracker's own
   seccomp filter composes correctly, since `USER_NOTIF` outranks `ALLOW`.
3. **CUSE.** Ruled out — see above.

## Roadmap

Ordered by dependency.

1. ~~**Shadow MMU**~~ — **done.** Walker, `mmap` shadowing, `invlpg`/CR3
   invalidation and #PF reporting, proven under direct execution.
2. ~~**MMIO exits**~~ — **done.** The effective address never had to be decoded:
   the CPU supplies it in `siginfo.si_addr`, so only width, direction and
   register needed recovering.
3. ~~**Exception and interrupt injection**~~ — **done.** IDT dispatch into a
   directly-executing guest, `iret` emulation, and asynchronous delivery via a
   signal kick. TSS/IST gates remain unhandled and are reported, not faked.
4. ~~**irqchip**~~ — **done.** LAPIC, PIT, 8259 PIC and I/O APIC, all serviced
   in-kernel so none of them ever becomes an exit. The PIT derives its counters
   from real host time, which is what lets a natively-executing `rdtsc`
   calibrate truthfully. `irqfd`/`ioeventfd` remain, and are thin over
   `raise_gsi()` once the ABI exists.
5. ~~**Segmentation**~~ — **done for GS**, which is what per-CPU data uses. The
   host leaves GS free (measured: host GS base is 0), so the guest gets the real
   register. FS still belongs to the host's TLS and is tracked but not applied.
6. **Guest userspace** — syscalls trapped by SUD (primitive already validated).
   Note the low-half port removed the need for SKAS *for addressing*: guest
   kernel and guest userspace now coexist in one host address space. Separating
   them is a protection problem, which is what PKU is for.
7. **KVM ABI surface** — the ~45 ioctls, `kvm_run` layout, capability reporting.
   Guest RAM must be memfd-backed so the shadow MMU can alias it.
8. ~~**Firecracker integration**~~ — **done.** `crates/kvm-ioctls-kvmu/`, a
   `kvm-ioctls`-shaped facade swapped in with a Cargo `[patch]`. Firecracker's
   source is not edited, only its dependency redirected. See
   `scripts/fc-build-patched.sh`, and PROGRESS.md §3 for the six real bugs the
   first boot attempt found -- none of which unit tests could have surfaced.
9. **SMP** — one host thread per vCPU; guest atomics already map to host atomics
   in `mem.rs`.

### Honest risk assessment

* Shadow-paging **cost** remains the open question, though its correctness no
  longer is. Hits are free — the host MMU resolves them with no software
  involvement — so the risk is concentrated in the miss rate during boot and in
  how often the guest reloads CR3. Each CR3 write currently discards the entire
  window, which is one syscall but throws away every mapping; a guest that
  context-switches heavily may need per-CR3 shadows before this is acceptable.
* Interrupt injection into natively-executing code is fiddly and a rich source of
  subtle guest corruption.
* The prototype runs guest code in the VMM's own address space. That is fine for
  a bring-up harness and **unacceptable as an isolation boundary** — a real
  deployment needs the guest in a separate process (which the SKAS work provides
  anyway).
* Timing: `rdtsc` executes natively and is not offset, so the guest sees host
  time. Fine for bring-up, wrong for migration/snapshotting.

## Reproducing

```bash
cargo test --release          # 128 tests: decoder, memory, MMU walker, end-to-end guest runs
cargo run --release --bin kvmu-demo
```

`scripts/` contains the harness that builds the non-nested VM, installs
Firecracker inside it, and reproduces both the baseline failure and the kvmu
results quoted above.

## Prior art

QEMU TCG and Bochs (full software emulation), User-Mode Linux (same ring-3 kernel
idea, but requires a modified guest kernel), gVisor's `systrap` platform (SUD-based
syscall interception for a sandbox, not a VM), and Dune (ring-0 userspace via
VT-x, which is what we cannot use). kvmu's specific combination — unmodified
guest kernel, direct ring-3 execution, unprivileged host, presenting a KVM-shaped
interface — does not appear to exist as a released system.
