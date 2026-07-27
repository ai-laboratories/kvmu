# PROGRESS — living log

**Keep this file updated.** It is the handoff document: what we're building, what
works, what is a proven dead end, exactly where we are stuck, and what to do
next. A new session should be able to read this file and resume without
re-deriving anything.

Last updated: 2026-07-27 (**unmodified Firecracker now runs on kvmu** and boots the guest into kernel C code)

---

## 1. The goal (Definition of Done)

Run a **fully booted Firecracker microVM** inside an ordinary cloud VM whose host
has **no nested virtualisation** and which therefore has **no `/dev/kvm`**.

```
bare metal (no nested virt exposed to the guest)
└── ordinary cloud VM          <- no /dev/kvm, unprivileged
    └── kvmu                   <- our userspace "KVM"
        └── Firecracker        <- unmodified
            └── microVM        <- Linux, fully booted   <== DoD
```

Not done. Section 6 says exactly where we are.

---

## 2. How it works (the core idea)

Guest ISA == host ISA == x86-64. So **don't emulate — execute**. Guest
instructions run on the real CPU in ring 3; we intercept only what the hardware
refuses to run there, using stock unprivileged Linux facilities:

| Guest action | Host mechanism | Signal |
|---|---|---|
| `hlt`, `in`/`out`, `mov %cr*`, `rd/wrmsr`, `cli`, `swapgs`, `lgdt`, `invlpg` | #GP at CPL 3 | `SIGSEGV` |
| `cpuid` | Intel CPUID faulting (`arch_prctl(ARCH_SET_CPUID, 0)`) | `SIGSEGV` |
| guest-userspace `syscall` | Syscall User Dispatch | `SIGSYS` |
| unmapped guest page | host page fault | `SIGSEGV` |
| **everything else** | **runs natively, full speed** | — |

`run()` saves host state with `getcontext`, enters the guest with hand-written
asm, and a trap lands in a signal handler holding the guest's whole register file
in the `ucontext`. From there we either patch the context and return (`sigreturn`
resumes the guest — the emulate path), or redirect the context to a trampoline on
the host stack (the VM-exit path).

**The blocker this design has to solve:** a guest Linux kernel lives at
`0xffff8880…`, and host userspace cannot map above 2^47. So a stock kernel can
neither be executed nor have its pointers dereferenced. Our answer is to
**rebuild the guest kernel with its memory layout in the low half**, so it runs
natively with zero binary translation (see §5).

---

## 3. What works (verified, with evidence)

### Direct-execution engine — working
* 128 tests green (`cargo test --release`): decoder, memory slots, page-table
  walker, and end-to-end tests that execute real guest instructions and assert
  the exit sequence.
* Port I/O follows KVM's exit/completion protocol (`in` value supplied by the VMM
  reaches guest RAX).
* Synthetic CPUID — guest sees `GenuineIntel` and our feature bits, not the host's.

### Runs in all three target environments
Measured with the same 800M-guest-instruction demo, 8 instructions emulated:

| environment | rate | notes |
|---|---|---|
| bare metal | 13.4 G insn/s | ≈2.9 IPC — genuinely native |
| non-nested KVM VM (no `/dev/kvm`) | 7.45 G insn/s | the actual target |
| Docker, **default seccomp**, no `--privileged` | 4.93 G insn/s | `kvm-in-docker` premise holds |

All 13 privileged instructions trap and resume, CPUID faulting works, and SUD
works in every one of those environments.

### Shadow MMU — working, and proven under direct execution
`crates/kvmu/src/mmu.rs`. Guest paging is projected onto host paging with the
identity relation **GVA == HVA**, which is exactly what the low-half kernel port
buys: every address the guest can name is one host userspace can `mmap`. Guest
code then dereferences its own pointers natively, and a miss arrives as
`SIGSEGV`.

* Full 4-level walker: 4K/2M/1G pages, permissions intersected across levels,
  CR0.WP, EFER.NXE, SMEP, SMAP, reserved-bit detection, A/D bits set atomically,
  non-canonical addresses reported as #GP rather than #PF, and hardware-accurate
  `error_code` composition.
* `crates/kvmu/tests/shadow_paging.rs` runs **real guest code on the real CPU**
  from guest VAs that exist only in the guest's own page tables. It proves
  demand paging, that a read-only guest PTE yields a read-only host mapping,
  that NX is enforced on fetch, and that `invlpg` / CR3 reload re-translate.
  Nothing is simulated: a wrong translation or permission would be caught by the
  CPU itself.

**Invalidation deliberately keeps no bookkeeping** — `invlpg` maps `PROT_NONE`
over one page, a CR3 write maps `PROT_NONE` over the whole window in a single
syscall. Both are idempotent, so they are correct whether or not the page was
mapped. That is not just tidy: the fill path runs *inside a signal handler*,
where allocating from the host heap could deadlock against a `malloc` lock held
by another thread. With nothing to track there is nothing to allocate.

The access type never has to be recovered by decoding the faulting instruction:
the host CPU already put the page-fault error code in `uc_mcontext.gregs[REG_ERR]`.

### MMIO exits — working
A guest access to a GPA with no memory slot behind it is an MMIO access. The
shadow MMU detects it (translation succeeds, `is_ram` says no) and emulates the
instruction into `Exit::Mmio { gpa, size, write, value }`, with reads completed
by the VMM through `complete_mmio_read()` exactly as port I/O already was.

The decode job turned out to be much smaller than feared: **the effective address
never has to be computed**, because the CPU already put it in `siginfo.si_addr`.
So none of ModRM's addressing modes need interpreting — only enough of the
encoding to recover width, direction, and which register the value comes from or
goes to. `decode_mem_access()` covers `mov` (register and immediate forms),
`movzx`, `movsx` and `movsxd`, which is what Linux's `readb`/`writel`/... family
compiles to. Anything else — a read-modify-write like `add %eax,(%rbx)`, or
`AH`/`CH`/`DH`/`BH` without REX — is **refused**, so an instruction we do not
fully understand produces an honest `Exit::Fault` instead of silently corrupting
guest state.

Verified with real guest code against an unbacked GPA: read, write, byte/word/
dword widths, `movzx` zero-extension, `movsx` sign-extension, the displacement
appearing in the reported GPA, and the undecodable case.

### Exception reflection — working
`inject_exception(vector, error_code)` reads the gate from the guest's own IDT
(through the guest's page tables), builds the 64-bit interrupt frame on the guest
stack, and vectors there. Guest kernel code runs in host ring 3, so a guest-kernel
exception is a *same-privilege* event: no stack switch, no TSS lookup. `iretq` is
intercepted and emulated to undo it.

A guest #PF is now reflected into the guest rather than exiting, which is what
real KVM does — hardware vectors it without the VMM ever seeing it. A guest with
no IDT yet (early boot, or a test harness) still gets `Exit::PageFault`.

The end-to-end test is the one that matters: the guest takes a #PF on a
not-present page, **its own handler runs as native code**, fixes its page table,
`iret`s, and the faulting instruction is retried and succeeds. RSP is restored
exactly.

Details that are easy to get wrong and are handled: RSP is aligned to 16 before
the frame is pushed; the pushed RFLAGS carries the guest's *virtual* IF from
`sregs` rather than the host's real one; an interrupt gate (type `0xE`) masks
interrupts and a trap gate (`0xF`) does not; and `iret` restores only the flags
ring 3 may actually set, never IF or IOPL.

Not yet handled, and reported rather than faked: **IST gates**, which switch to a
stack named by the TSS. Linux uses IST only for #DF/#NMI/#MC/#DB.

### Segment bases — working
x86-64 Linux reaches **every** per-CPU variable through `%gs`, so this is not
optional. Measured on the host: `FS base = 0x7566…` (glibc TLS), **`GS base = 0`
and unused**. So GS is handed to the guest outright — the real hardware GS base
is programmed from `sregs.gs_base`, and `%gs:offset` in guest code executes
natively with no software path at all.

* `wrmsr`/`rdmsr` on `MSR_{FS,GS,KERNEL_GS}_BASE` are tracked in `sregs`, and a
  write to `MSR_GS_BASE` takes effect on the hardware immediately.
* `swapgs` exchanges the two halves and re-programs the base before returning to
  guest code.
* GS is handed back to the host on every VM exit.

**FS is tracked but deliberately not applied.** FS is where the *host's* TLS
lives, so a guest FS base would make the signal handler fault on its first libc
call. Applying it needs the handler to restore host FS in asm before any Rust
runs (§9). Guest userspace is not wired up yet, so this does not block a boot.

`arch_prctl(ARCH_SET_GS)` is used rather than `wrgsbase`; the host does have
`fsgsbase`, so that is an easy optimisation once there is a boot to measure. It
only runs on a guest entry or a `swapgs`, never per memory access.

### Interrupt injection — working
`IrqLine` is a lock-free 256-bit pending set behind an `Arc`, clonable to a timer
thread or irqchip, so interrupts can be raised from another thread while the vCPU
is executing guest code. It is lock-free because it is also read from the signal
handler.

Delivery is gated on the guest's virtual IF (`sregs.interrupts_enabled`, already
maintained by `cli`/`sti`) and happens at the four points hardware would allow:

| point | why |
|---|---|
| guest entry | anything raised while we were outside |
| `sti` | unmasking makes a held-off vector deliverable |
| `iret` | restores IF, so the *next* pending vector goes in |
| async kick (`SIGUSR1`) | pulls the vCPU out of a running guest |

The `iret` point was **found by a failing test**: with two vectors pending, only
one was delivered, because after the handler returned there was no boundary at
which the second could be taken.

The highest-numbered pending vector wins, matching x86 priority.

The async path is the one that matters for a timer tick, and it is tested
without any way to pass by accident: the guest spins on a memory location that
**only the interrupt handler ever writes**, on a separate thread, while the test
raises a vector and `tgkill`s the vCPU thread. If delivery did not work the test
would hang rather than pass.

### Local APIC — core working
`crates/kvmu/src/lapic.rs`. Firecracker requires an **in-kernel** irqchip
(`KVM_CREATE_IRQCHIP`), so LAPIC accesses must never surface as an MMIO exit.
They do not: the guest's `mov` to `0xfee000xx` faults, the shadow MMU sees a GPA
with no RAM behind it, and the access is routed to the device and retired in
place. The end-to-end test asserts the exit is `Hlt`, not `Mmio` — i.e. that the
VMM never saw it.

Working: the register page with correct read-only/reserved behaviour, aligned
32-bit-only access, SVR software-enable, TPR/PPR, ISR + EOI, and the timer in
one-shot and periodic modes with the divide configuration honoured.

The timer is driven by an **injected nanosecond clock** (`advance_clock`) rather
than reading one itself, which keeps it deterministic under test and lets the VMM
choose between a `timerfd`, a run-loop poll, or a synthetic clock.

One behaviour that is easy to get backwards and is tested: a masked or
software-disabled APIC **still counts down**, it just does not deliver. Stopping
the countdown instead would kill the timer permanently the first time a guest
masks it.

Still missing, and the reason a real kernel will not trust this yet: **the PIT
and IOAPIC**. Linux calibrates the LAPIC timer against the PIT or HPET, so
`APIC_TIMER_HZ` is currently a nominal value nothing can check. IPIs are absent
too, but they need SMP.

### PIT and 8259 PIC — working
`crates/kvmu/src/pit.rs`, `crates/kvmu/src/pic.rs`. Both are in-kernel: guest
`in`/`out` on their ports is retired without the VMM ever seeing it, the same way
LAPIC MMIO is. The end-to-end tests assert `Exit::Hlt` rather than `Exit::Io`,
which is what proves it.

**Why the PIT counts in real time.** Guest `rdtsc` executes *natively* and
returns the host TSC, so for `pit_calibrate_tsc()` to arrive at a truthful number
the PIT must advance at the true 1.193182 MHz in real host time. Counters are
therefore derived from elapsed nanoseconds when the guest reads them, never
stepped by a tick — which also means an infrequently-polled PIT is still exactly
right, with no drift to accumulate. A test asserts that a 10 ms program takes
10 ms.

The calibration path is reproduced instruction-for-instruction in a test: gate
low via port `0x61`, channel 2 into mode 0, write the latch, gate high, then poll
bit 5 of `0x61` for the output to go high. That bit is the whole reason channel 2
and port `0x61` exist here.

The PIC's awkward part is that each port means something different depending on
where you are in the ICW1..ICW4 sequence, so that state machine is the device.
Fixed priority, cascade through master IRQ2, specific and non-specific EOI, and
OCW3's register select are all modelled and tested. A guest programming it with
Linux's exact `init_8259A()` sequence gets IRQ0 mapped to its chosen base.

Wired together: PIT channel 0 → IRQ0 → PIC → vector → `IrqLine` → the vCPU's
next delivery point → the guest's own handler. That whole chain is one test.

### I/O APIC — working
`crates/kvmu/src/ioapic.rs`. The piece that turns a device's interrupt line into
a vector, so it is what `irqfd` will sit on. MMIO at `0xfec00000`, programmed
through an index/data register pair, with 24 redirection entries. It plugs into
the same MMIO route the LAPIC already used.

The part that matters is **level vs edge**. A level-triggered entry sets *remote
IRR* on delivery and will not deliver again until the LAPIC's EOI clears it —
that interlock is what stops a still-asserted device line from re-interrupting
before its handler has quiesced the device. So a guest `mov` to the LAPIC EOI
register also has to reach the I/O APIC, and it does; without that wiring a level
device would interrupt exactly once and then go silent forever.

Both directions are tested from real guest code: a guest driver programs entry 5
over MMIO, a device asserts the GSI, and the vector arrives at the guest's own
handler; and a handler that writes the LAPIC EOI releases the level line so it
can fire again.

Writing an end-to-end test for the *still-asserted* case livelocked, which is the
correct behaviour rather than a bug: a device that never drops its line keeps
interrupting forever. The unit tests cover that path; the end-to-end test models
a driver that quiesces its device.

### KVM object model — working, and measured against Firecracker's source
`crates/kvmu/src/kvm.rs`, `crates/kvmu/tests/kvm_abi.rs`. Not a guess at the ABI:
Firecracker v1.13.1's source was downloaded and its `kvm-ioctls` call surface
enumerated (it pins `kvm-ioctls 0.23` / `kvm-bindings 0.13`). The integration
test walks the same path `Vmm::new()` takes and then runs real guest code:

```
Kvm::new()                       api version 12, then 14 capability checks
kvm.create_vm()
vm.set_tss_address(0xfffbd000)
vm.create_irq_chip()             -> LAPIC + 8259 + I/O APIC
vm.create_pit2(SPEAKER_DUMMY)    -> PIT
vm.set_user_memory_region(..)
vm.create_vcpu(0)
loop { match vcpu.run()? { .. } }
```

Confirmations from reading the source rather than assuming:
* the 14 required capabilities match what DESIGN.md already listed;
* `KVM_PIT_SPEAKER_DUMMY` exists specifically so that **port `0x61` does not
  exit to userspace** — which our PIT already handles in-kernel;
* the x86-64 ordering constraint is real: the irqchip must be created *before*
  `KVM_CREATE_VCPU`.

**`Hlt` never reaches the VMM.** Firecracker treats a `Hlt` exit as fatal
because real KVM parks a halted vCPU internally, so `VcpuFd::run()` parks and
resumes on a deliverable interrupt. Tested: the guest halts, a device raises a
vector, and the guest wakes, takes its handler, and runs on past the `hlt`.

#### Guest RAM: adoption, not discovery
The shadow MMU aliases every guest frame at a second host address, which a
private anonymous mapping cannot do — but an unmodified VMM allocates exactly
that. **`adopt_region()` re-backs the VMM's mapping in place**: create a `memfd`
of the same size, copy the existing contents in, then `MAP_FIXED` it over the
VMM's own range. The VMM keeps its `userspace_addr`, sees the same bytes, and
needs no source change.

Copying first is not optional — a VMM may populate guest memory *before*
registering it, and silently zeroing a loaded kernel would be a miserable bug to
find. A test writes a pattern before registration and asserts it survives.

**Dead end found on the way:** recovering the descriptor from
`/proc/self/map_files` would have been tidier, but those symlinks are `EPERM` to
an unprivileged process — measured on the target host, listing works and
`open()` does not.

#### Known limit
`VmLayout` puts the arena and the 16TB shadow window at fixed host addresses, so
**one process hosts one VM** (which is how Firecracker runs anyway).
`create_vm_with_layout()` exists for tests that need several. SMP will also need
`Shadow` shared behind an `Arc` rather than owned by the vCPU, since every vCPU
of a VM shares one guest address space.

### **Unmodified Firecracker runs on kvmu** — the DoD path is open
`crates/kvm-ioctls-kvmu/` is a `kvm-ioctls`-shaped facade over kvmu, substituted
with a Cargo `[patch]`. Firecracker's *source is not edited* — only its
dependency is redirected, which the constraints explicitly allow. Reproduce with
`scripts/fc-build-patched.sh`.

```
Running Firecracker v1.13.1
Artificially kick devices
Successfully started microvm that was configured from one single json   <== past /dev/kvm
kvmu: INJECT vector=14 err=Some(0) at rip=0x421421bb cr2=0x100000007000
kvmu: INJECT vector=6  err=None    at rip=0x4214dd54
```

Read that trace carefully, because it is the whole thesis working at once:

* Firecracker got through its **entire** startup — capability gate, irqchip,
  PIT, memory registration, vCPU creation, CPUID normalisation, register setup —
  and started the microVM. The baseline dies at `open("/dev/kvm")`.
* The guest ran `startup_64` → `secondary_startup_64` → `x86_64_start_kernel`,
  switching to **its own CR3** and jumping to its **low-half virtual** text at
  `0x410000ac`, with every page arriving by demand fault through the shadow MMU.
* `INJECT vector=14 ... cr2=0x100000007000` is `copy_bootdata` touching
  `__va(real_mode_data)` — the direct map at 16TB. kvmu vectored the #PF into
  the guest's **own** early handler, which called `early_make_pgtable`, built the
  mapping, `iret`ed, and the guest carried on. That is exception reflection
  working inside a real Linux kernel.
* `INJECT vector=6` is a `WARN()` in the FPU xstate init, delivered as #UD.

### **BREAKTHROUGH — the guest console is alive and Linux runs to `sched_init`**

Two fixes, in order, took the boot from "silent #UD in FPU init" to a fully
narrated early boot:

**1. CPUID made self-consistent.** `set_cpuid2` is no longer a no-op; the guest
now answers from one synthetic table. **51 CPUID queries** are served in a boot
and the guest reads `GenuineIntel`. The FPU-xstate `WARN()` that used to kill the
boot is gone.

**2. The KVM *completion protocol* — the fix that opened the console.** This is
the one worth remembering. On `KVM_EXIT_IO` with direction *in* (and on
`KVM_EXIT_MMIO` read), KVM does not expect the VMM to *call* anything: the VMM
answers by **writing the value into the shared `kvm_run` data buffer**, and KVM
applies that buffer back into the guest's register/destination on the next
`KVM_RUN`. The facade produced the exit and handed out `&mut self.io_data`, but
**never applied what the VMM wrote back into the guest** — so every `in`
re-delivered the guest's stale value.

The visible symptom was an exit storm on **port 0x3FD, the UART Line Status
Register**: the kernel polls LSR for "transmitter holding register empty" before
each character, Firecracker kept answering "ready", the guest never saw the
answer, and it spun forever printing nothing. *The console was not broken — the
guest was never told it could write.*

The fix is a `completion_pending` flag in `crates/kvmu/src/kvm.rs`: an `IoIn` /
`MmioRead` exit arms it, and the next `run()` applies the VMM's answer to the
guest before resuming. `IoOut` / `MmioWrite` do not arm it — nothing comes back.

With that, the guest prints its banner, e820 map, zone init, `Memory: 240364K
available`, `SLUB`, `Dynamic Preempt: none` — i.e. it clears `setup_arch`,
`trap_init`, `mm_init` and `sched_init` under direct execution.

### **Paravirt IF — done, and it worked**

Implemented as planned below and confirmed: the `Interrupts were enabled *very*
early` WARN is **gone** and the guest runs on through `rcu_init`, `NR_IRQS`,
`srcu_init`, `console_init` ("Console: colour dummy device 80x25", "printk:
console [ttyS0] enabled" — the *real* 8250 driver now, not just earlyprintk),
APIC mode selection and all of `setup_local_APIC()`.

* Guest side: `kernel/pvirq.py` (run after `lowhalf.sh`) rewrites the
  `arch_local_irq_*` accessors in `arch/x86/include/asm/irqflags.h` to read and
  write a shared word instead of `pushfq`/`popfq`, and adds `kvmu_pv_irq`
  (`.data`, so `clear_bss()` cannot reach it) plus the probe in
  `x86_64_start_kernel()`.
* kvmu side: `Vcpu::pv_irq_gpa` with `irq_enabled()` / `set_irq_enabled()` /
  `set_irq_pending()`; every former `sregs.interrupts_enabled` use now goes
  through them, so `cli`/`sti`, exception gates and `iret` all agree with what
  the guest can see.
* Handshake: CPUID leaf `0x40000010` reads back `KVMU` in EBX/ECX/EDX (answered
  by kvmu itself, never from the VMM's table, and purely additive to the leaves
  Firecracker synthesises); the guest then publishes the physical address of its
  word through MSR `0x4b564d20`.

**The known-good reference survived**, which was the point of gating on a runtime
flag rather than a config symbol: `kvmu_pv_irq_on` is false on real KVM and bare
metal, so one vmlinux boots on both. Verified by A/B — the *old* kernel under the
*new* kvmu still reproduces the old WARN and panic exactly, so none of the kvmu
changes altered existing behaviour. 128 tests still pass.

### **The guest clock — done, and the guest now keeps time**

`Vcpu::advance_clock()` had no callers outside the test suite. It has two now:

* **A `kvmu-tick` thread**, started lazily by `VcpuFd::run()`, which does nothing
  but deliver `KICK_SIGNAL` to the vCPU thread at 1kHz. Real KVM advances guest
  timers in the kernel, so Firecracker has no timer thread to lend us. The thread
  deliberately touches no device state: the vCPU services its own clock from the
  trap handler, so every device mutation stays on the thread that owns it.
* **The run loop**, on each pass, because a vCPU parked on `hlt` is not executing
  and so cannot be signalled — the tick meant to wake it would never land.

Result: `jiffies` advances, and the guest calibrates itself against our 8254:

```
[    0.000000] tsc: Using PIT calibration value
[    0.000000] tsc: Detected 3303.534 MHz processor
[    0.001576] Calibrating delay loop (skipped) ... 6707.03 BogoMIPS
```

Timestamps advance from here on, which they never did before.

**Two signal-handling bugs the tick exposed**, both worth keeping in mind because
each looked like guest corruption rather than a host bug:

1. **The kick nested inside a trap handler.** `sa_mask` was empty, so a tick could
   interrupt a `SIGSEGV` mid-emulation and build an interrupt frame from a
   half-updated register file. Fixed by adding `KICK_SIGNAL` to `sa_mask` — and
   only that: faults must stay deliverable, because the delivery path writes the
   interrupt frame to the guest stack and legitimately takes a shadow-MMU fault.
2. **The kick was accepted anywhere `CURRENT` was set.** `in_guest` short-circuited
   to true for `KICK_SIGNAL` regardless of RIP, so a tick landing in the entry
   trampoline or in host-side emulation captured *our* registers into the guest
   register file — the §9 gotcha, arriving from a new direction. Now a kick is
   taken only when RIP is genuinely in the arena or the shadow window; otherwise
   it is dropped, which costs nothing because the vector is already pending and
   is delivered at the next entry.

Both presented identically: the guest executing garbage and dying on `SIGILL`.

### Three more first-contact bugs, found and fixed

**CPUID subleaf enumeration was an infinite loop.** `lookup_cpuid` fell back to a
leaf's *first* entry when it had no entry for the requested subleaf. For a
subleaf-indexed leaf that is not an approximation, it is a hang: Linux's
`detect_extended_topology()` walks leaf `0xB` until a subleaf reports level type
0, and answering every subleaf with subleaf 0's `ecx=0x100` (type 1) meant it
never stopped. Caught it live at **subleaf 3,978,913**, 243MB of trace in 45
seconds. Now `SUBLEAF_INDEXED_CPUID` leaves read back as zero for any subleaf we
do not describe, and leaf `0xB` has a proper terminating subleaf 2.

**`int3` was not handled at all.** Linux uses `int3` as a mechanism, not just for
debuggers: `text_poke_bp()` parks one on an instruction it is rewriting so other
CPUs trap into an emulator while the patch lands. `SIGTRAP` was not even in the
`sigaction` list, so the host default action killed the process. Now reflected as
guest vector 3. #BP is a *trap*: RIP has already advanced past the `int3`, which
is exactly what #BP pushes, so unlike the privileged-instruction path RIP must
**not** be rewound.

**`stac`/`clac` were undecoded.** Once the guest turns on SMAP (`cr4=0x3106b0`)
it brackets every deliberate user-memory access with them, and both `#UD` at
CPL > 0 so they arrive as traps. Added to the `0f 01` mod=3 table (`/1` with
rm=2 and rm=3) and emulated by moving `RFLAGS.AC`. `mmu::translate` documents
that SMAP's AC override is the caller's job — that caller now exists, and masks
`CR4.SMAP` out of the walk when AC is set.

### **The shadow MMU was never invalidated by the guest** — the big one

`__text_poke` died on its own `BUG_ON(memcmp(addr, opcode, len))`. Fixing the
oops printer first (below) made the registers legible and gave it away: `R08 =
0x3e` was the byte being written, `RAX = 0xb2` the memcmp difference, and
`0x3e + 0xb2 = 0xf0` — the original `lock` prefix. **The write never landed.**

The trace showed exactly one shadow fault on the poking page for the whole boot,
and none at all on the text page being verified. Reading the code explained why:

```rust
Insn::Sgdt | Insn::Sidt | ... | Insn::Wbinvd | Insn::Invd | Insn::Invlpg
| Insn::Lmsw | Insn::Smsw => self.resume(uc, next),      // <- invlpg: a no-op
```

`Shadow::invlpg()` and `Shadow::flush_all()` both existed, were documented here
as working, and were **unit-tested** — and had *zero callers*. `write_cr` simply
recorded CR3 without touching the shadow. So the guest could change a PTE, flush
the TLB, and keep right on using the stale host mapping.

For `__text_poke` that is fatal, because it repoints **one** scratch page at each
frame it patches in turn:

| step | what the guest does | what kvmu did |
|---|---|---|
| poke #1 | point `poking_addr` at frame A, write | fault, map → A, write lands ✓ |
| | `pte_clear` + `invlpg(poking_addr)` | **ignored**, mapping survives |
| poke #2 | point `poking_addr` at frame B, write | no fault — write lands on **A** |
| | `memcmp` frame B's text | unchanged → `BUG_ON` |

Now `Insn::Invlpg` carries its effective address (the decoder already computed
one for `lgdt`/`lidt`) and drops that page, and `write_cr` flushes the window —
but **only when a bit that changes translation actually changes**. The first
version flushed on every CR0/CR3/CR4 write, which was so slow the guest's own
timing loops failed (`tsc: Unable to calibrate against PIT`); CR0.TS alone is
rewritten on every FPU switch.

**This was not a small bug.** With correct invalidation the guest immediately
started seeing memory it had been reading stale, and behaved differently:

```
 before: ACPI: Early table checksum verification disabled   (garbage tables)
         APIC: Switch to virtual wire mode setup
         NR_IRQS: 4352, nr_irqs: 24, preallocated irqs: 16
 after:  ACPI: Core revision 20220331                       (MADT parsed)
         APIC: Switch to symmetric I/O mode setup
         NR_IRQS: 4352, nr_irqs: 32, preallocated irqs: 0
```

### Two consequences of the guest finally reading correct memory

**The timer moved to the I/O APIC.** In symmetric I/O mode the guest masks the
8259 and routes the same line through the I/O APIC, so feeding only the PIC meant
the tick stopped. `advance_clock()` now offers a channel-0 tick to both, on GSI 0
and GSI 2 (where the ACPI interrupt source override conventionally puts it); a
masked redirection entry yields nothing, so offering both is safe.

**The guest stopped being able to calibrate its TSC — correctly.** Firecracker's
MADT declares no PC-AT 8259, so `nr_legacy_irqs()` is 0 and
`pit_calibrate_tsc()` returns `ULONG_MAX` without measuring anything:

```c
	if (!has_legacy_pic()) {
		udelay(10 * USEC_PER_MSEC); ...
		return ULONG_MAX;
	}
```

That is what real Firecracker guests do too — they take the TSC frequency from
**CPUID leaf 0x15** instead, and our table stopped at leaf `0xb`. Added leaf 0x15
(crystal ratio) and 0x16 (base MHz), with the frequency **measured** from the
host TSC at startup rather than invented: guest `rdtsc` executes natively, so the
guest's TSC frequency *is* the host's and can only be reported, never chosen.

### Oops output was blind, and that was a low-half port bug

Every oops in this project's history printed `Code: Unable to access opcode bytes
at 0x...`. The cause was in the guest kernel, not kvmu:

```c
bool copy_from_kernel_nofault_allowed(const void *unsafe_src, size_t size)
{
	return vaddr >= TASK_SIZE_MAX + PAGE_SIZE && __is_canonical_address(...);
}
```

It assumes every kernel address is above the user range. In the low-half layout
the direct map, vmalloc and vmemmap still are — but the **kernel image and
modules are not**: they sit at 1–2GB, far below `TASK_SIZE_MAX` (≈16TB). So the
test rejected every kernel text address, `copy_from_kernel_nofault()` returned
`-ERANGE`, and `show_opcodes()` fell through to the failure message. It also
silently disabled every other nofault read of kernel text (kprobes, ftrace, bpf).

`kernel/lowhalf.sh` now also allows `[__START_KERNEL_map, MODULES_END)`, which
userspace cannot reach anyway (it is held above 512GB by
`CONFIG_DEFAULT_MMAP_MIN_ADDR`). Oopses print their instruction bytes now:

```
Code: ... e8 8d 82 8d 00 85 c0 0f 84 a9 fe ff ff <0f> 0b 48 c7 05 ...
```

That is what made the `__text_poke` bug above findable, so it paid for itself
immediately.

### Where the Firecracker boot stops now — the jump to userspace

**The guest kernel now boots to completion.** 210 distinct kernel log lines,
against 27 at the start of this session:

```
[    0.314366] Freeing initrd memory: 3612K
[    0.378595] sched_clock: Marking stable (339271321, 35324344)->(2534293151, -2159697486)
[    0.399408] Loading compiled-in X.509 certificates
[    0.401733] zswap: loaded using pool lzo/zbud
[    0.436998] Freeing unused kernel image (initmem) memory: 1564K
Error: RunWithoutApiError(Shutdown(GenericError))
```

Driver init, netlink, IPv6, PF_PACKET, PF_VSOCK, taskstats, X.509, zswap, and the
initramfs **unpacked**. `Freeing unused kernel image (initmem)` is the last thing
`kernel_init()` prints before it execs `/init` — so the guest dies on its **first
entry into userspace**, which is exactly the one piece listed below as built and
validated but never wired in.

Nothing here is mysterious; it is the next scheduled task arriving on time.

### The earlier diagnosis, for the record — virtual IF is not observable

Immediately after `sched_init()`, `start_kernel()` checks its own interrupt flag:

```
[    0.000000] Dynamic Preempt: none
[    0.000000] ------------[ cut here ]------------
[    0.000000] Interrupts were enabled *very* early, fixing it
[    0.000000] invalid opcode: 0000 [#1] PREEMPT SMP
[    0.000000] RIP: 0010:start_kernel+0x245/0x45d
[    0.000000] RSP: 0000:0000000042003ee8 EFLAGS: 00010202
[    0.000000] Kernel panic - not syncing: Attempted to kill the idle task!
```

`EFLAGS: 00010202` — **IF is set**, and the WARN is right.

**Root cause, and it is architectural, not a typo.** kvmu keeps the guest's IF as
a *virtual* bit (`sregs.interrupts_enabled`), maintained by `cli`/`sti`, which
`#GP` in ring 3 and are therefore interceptable. But the guest does not read IF
with `cli`/`sti` — `irqs_disabled()` compiles to `native_save_fl()`, i.e.
**`pushfq; pop`**. `pushfq` is *not privileged*: it executes natively in ring 3
and returns the **host's real EFLAGS**, where IF is always 1 because we run with
host interrupts enabled. The virtual bit is invisible to the guest.

Verified in the guest's own tree, not assumed:
`linux-6.1/arch/x86/include/asm/irqflags.h` defines `native_save_fl()` as
`asm volatile("pushf ; pop %0")`, and its paravirt replacement is gated on
`#ifdef CONFIG_PARAVIRT_XXL` (lines 62–120). The guest config has
`CONFIG_PARAVIRT=y` but **not** `PARAVIRT_XXL` — hence the "Booting
paravirtualized kernel on bare hardware" banner while the irqflags path is still
the raw native one. Turning `PARAVIRT_XXL` on would not help by itself either:
with no hypervisor registered, `pv_ops.irq.*` just point at the same native
`pushfq`.

`decode.rs:205` already admits the other half of this: `0x9d => popfq: only traps
via other means`. So both directions are broken by the same fact:

| guest code | what it means | what actually happens |
|---|---|---|
| `cli` / `sti` | set IF | `#GP` → intercepted → virtual IF tracked ✓ |
| `pushfq` (`irqs_disabled`, `local_irq_save`) | read IF | runs natively → **always reads IF=1** ✗ |
| `popfq` (`local_irq_restore`) | restore IF | runs natively → **silently ignores IF** ✗ |

The second failure is worse than the WARN: after one `local_irq_save`/`restore`
pair the virtual IF is stuck **off** until the next `sti`, so timer interrupts
would stop being delivered. This must be fixed before any tick-driven boot.

Secondary symptom, not yet chased: the WARN's `ud2` was **not recognised as a
WARN** — `report_bug()` missed it and the kernel oopsed with `invalid opcode`
plus `Code: Unable to access opcode bytes at 0x4214308f` and
`CR2: 0000100002400000`. That means a kernel-text / `__bug_table` read through
the shadow MMU faulted where it should not, and that CR2 (a direct-map address)
looks stale relative to the reported faulting address. Worth a look once IF is
fixed, since the WARN then stops firing and may hide it.

### What the boot attempt found — six real bugs
None of these were visible from unit tests; each needed a real kernel.

**1. The shadow window has to span the guest's whole layout, not just its text.**
It was based at 16TB, but a guest starts *identity-mapped*: its first addresses
are Firecracker's boot layout (zero page `0x7000`, stack `0x8ff0`, kernel
`0x1000000`). Then it needs the direct map at 16TB and vmemmap at 48TB. The
window is now `[0x1000, 64TB)`. A window ending at 16TB stops one byte short of
the first direct-map access a guest kernel ever makes.

**2. This needs `vm.mmap_min_addr` lowered.** `0x7000` and `0x8ff0` are below the
usual 64KB floor: `sudo sysctl -w vm.mmap_min_addr=4096`. Page zero is left
unmapped deliberately, so a guest null dereference still faults.

**3. Large-page fills must degrade to 4K at the window edge.** Firecracker
identity-maps the first gigabyte with **2MB pages**, so the very first guest
stack write asked to map `[0, 2MB)` — which straddles the window base. Falling
back to a 4K fill is always safe: the shadow is a cache, so finer granularity is
never wrong, only slower.

**4. `sigaltstack` is per-thread; `sigaction` is not.** Firecracker creates vCPUs
on the main thread and runs each on its own. The handler was registered
process-wide but the alternate stack only existed on the creating thread, so the
first fault taken on a not-yet-shadowed guest stack made the handler fault too —
fatal, and invisible, because a fault inside a handler never reaches `on_signal`.
`run()` now installs the alt stack on whichever thread enters the guest.

**5. The guest can wipe the host's FS base without trapping.** `mov %eax,%fs`
with a **null selector** is legal at CPL 3, so it executes natively and clears
`FS_BASE` — and `secondary_startup_64` does exactly that. Rust's `thread_local!`
is FS-relative, so the handler's first line dereferenced `%fs:-0xa8` against a
zero base and died. Signals now enter through an asm trampoline that restores FS
with a raw `arch_prctl` before any Rust runs. The value lives at the base of the
thread's own alternate stack (found by masking RSP, guarded by a magic word),
because a global would have one thread restoring another's — which cargo's
concurrent tests catch immediately.

**6. Instructions the "trapping subset" had never seen.** A real kernel entry
uses them all in the first few hundred instructions: segment loads (`mov %eax,%ds`
— and note the *null-selector* forms do **not** trap), `lretq` (the far return
into the guest's own CS), `lgdt`/`lidt` with a real memory operand, `xgetbv`/
`xsetbv`, and `ud2`. `lidt` mattered most: without honouring it we did not know
the guest's IDT, so we could not vector its page faults — and Linux builds its
early page tables *from its own #PF handler*. That needed a real
effective-address decoder (`decode_ea`), the one place the CPU cannot hand us the
address, because `lgdt`/`lidt` #GP at CPL 3 *before* touching memory.

`ud2` is not an instruction we fail to understand — it exists to raise #UD, and
`WARN()` depends on the handler decoding a bug-table entry and **continuing**.
It is now injected rather than reported.

### Facts measured from Firecracker's source, not assumed
* It pins `kvm-ioctls 0.23` / `kvm-bindings 0.13`, and needs Rust **1.87.0**.
* The public surface it imports is exactly: `Cap`, `DeviceFd`, `IoEventAddress`,
  `Kvm`, `KvmRunWrapper`, `NoDatamatch`, `VcpuExit`, `VcpuFd`, `VmFd`.
* **The only `kvm_run` field it touches is `immediate_exit`.** That is what makes
  the facade possible at all — kvmu has no descriptor to `mmap`, so
  `KvmRunWrapper` is an ordinary shared page.
* It creates vCPUs **before** registering guest memory (`builder.rs:170-171`), so
  a vCPU cannot snapshot the memory map at creation. Memory is synced lazily
  behind a generation counter.
* `KVM_PIT_SPEAKER_DUMMY` exists so port `0x61` does **not** exit to userspace —
  which our in-kernel PIT already handles.
* Capability numbering is historical and not guessable: an early version of
  `cap` guessed `XSAVE`/`XCRS` as 70/71 (they are 55/56) and Firecracker aborted
  with `Missing KVM capabilities: 0x38`. The facade now derives `Cap` from
  `kvm_bindings` with a `const` assertion tying the two together.

### Guest RAM: adoption, not discovery
The shadow MMU aliases every guest frame at a second host address, which a
private anonymous mapping cannot do — but an unmodified VMM allocates exactly
that. `adopt_region()` re-backs the VMM's mapping in place: create a `memfd` of
the same size, copy the existing contents in, then `MAP_FIXED` it over the VMM's
own range. The VMM keeps its `userspace_addr`, sees the same bytes, and needs no
source change.

Copying first is not optional — a VMM may populate guest memory *before*
registering it, and silently zeroing a loaded kernel would be a miserable bug.

**Dead end found on the way:** recovering the descriptor from
`/proc/self/map_files` would have been tidier, but those symlinks are `EPERM` to
an unprivileged process — measured, listing works and `open()` does not.

### Firecracker baseline failure — characterised
In the non-nested VM, Firecracker v1.13.1 accepts its whole configuration and
dies at exactly one point:
```
PUT /boot-source / /drives/rootfs / /machine-config   -> 204
PUT /actions {"action_type":"InstanceStart"}
  -> 400: Start microvm error: Kvm error:
     Error creating KVM object: No such file or directory (os error 2)
```
That single `open("/dev/kvm")` is the entire gap.

### Guest kernel baseline — working reference
Linux 6.1 + Firecracker-validated config builds in our Docker toolchain and
**boots under Firecracker on real KVM**, reaching the expected
`mount_block_root` panic with no rootfs. Any later failure is attributable to our
changes, not the config.

### Low-half kernel — **boots to full userspace**
| | `_text` virtual | physical |
|---|---|---|
| baseline | `0xffffffff81000000` | `0x1000000` |
| low-half | **`0x0000000041000000`** | `0x1000000` |

A Linux kernel living entirely below 2^47, with **no binary translation**, that
boots under unmodified Firecracker on real KVM all the way to PID 1. Verified
end-to-end with an Alpine initramfs (`scripts/make-initramfs.sh`):

```
Run /init as init process
kvmu-init: ======== LOW-HALF GUEST USERSPACE IS ALIVE ========
kvmu-init: uname: Linux (none) 6.1.0 #6 SMP PREEMPT_DYNAMIC x86_64 Linux
kvmu-init: init pid=1 uid=0
kvmu-init:   b0ae34f6000-b0ae34fc000 r--p ... /bin/busybox        <- ~11.0 TB
kvmu-init:   fc6ccb03000-fc6ccb17000 r--p ... /lib/ld-musl-x86_64.so.1
kvmu-init:   fff57d9a000-fff57dbb000 rw-p ... [stack]             <- ~16 TB
kvmu-init:   fff57de0000-fff57de2000 r-xp ... [vdso]
kvmu-init:   child 1: forked-ok-1 ... child 3: forked-ok-3
kvmu-init:   tmpfs wrote 65536 bytes
kvmu-init: _stext = 0000000041000000 T _stext
kvmu-init: _etext = 0000000041c00588 T _etext
kvmu-init:   refused, as designed          <- non-PIE ET_EXEC rejected
```

Every user VA is `>= 512GB` and `< 2^47`, and the guest reports its own kernel
text at **`0x41000000`** — 1GB, in the low half. fork/exec, tmpfs, vdso and the
PIE-only invariant all hold. **This was the blocker the whole design hinged on,
and it is now closed.**

**Reproduced from scratch.** The whole pipeline was rebuilt from a pristine
`linux-6.1` tarball — `lowhalf.sh`, `lowhalf-head64.py`, `lowhalf.config`, build,
boot — and produced a byte-identical layout and the same successful boot. Every
patch applied cleanly with no manual intervention, so the scripts in `kernel/`
are the whole story: there is no undocumented hand-editing hiding in the result.

Artifact: `$KVMU_DIR/vmlinux-lowhalf-boots` (`KVMU_DIR` defaults to
`~/.cache/kvmu-kernel`).

### `scripts/kvmboot.c` — the tool that made the above tractable
Firecracker reports a triple fault as a bare `KVM_EXIT_SHUTDOWN` with no
register state, which is useless when the kernel dies before it can print.
`kvmboot` reproduces Firecracker's exact boot environment (same GDT/IDT/page
tables at `0x500`/`0x520`/`0x9000`, same zero page at `0x7000`, same register
values, LinuxBoot 64-bit protocol) but dumps full vCPU state on any exit and can
single-step with a ring buffer of the last 256 RIPs.

It found the first bug in one run. Validate it by booting `vmlinux-baseline`:
both kernels reach `smpboot: CPU 0 Converting physical 36 to logical package 0`
and stall there — `kvmboot` writes no MP table, so anything past SMP bring-up
needs real Firecracker.

**Caveat when single-stepping:** KVM implements `KVM_GUESTDBG_SINGLESTEP` with
`EFLAGS.TF`, so the guest's own `popf` in `secondary_startup_64` silently turns
tracing off. A trace that just stops is not necessarily a hang.

---

## 4. Dead ends — **do not retry these**

| Idea | Why it fails | Evidence |
|---|---|---|
| **CUSE to serve `/dev/kvm`** | `cuse_frontend_fops` in `fs/fuse/cuse.c` has **no `.mmap`**, and Firecracker must mmap the vcpu fd for `kvm_run`. CUSE also cannot return fds from an ioctl, but `KVM_CREATE_VM`/`KVM_CREATE_VCPU` both do. | kernel source |
| **FS/GS segment-base rebasing** as a free MMU fast path | The base *is* added, but **any effective address in the kernel half faults regardless of the base** — the CPU will not wrap a high-half EA into the low half. | `scripts/probe-segrebase.c` |
| **LA57 (5-level) rebase** | Neither test machine has `la57`; both report 48-bit VA. mmap above 2^48 fails. Cannot be assumed in cloud VMs. | `scripts/probe-primitives.c` §4 |
| **Kernel module to map high-half addresses** | The kernel half is where the *host* kernel lives. Nothing can map guest kernel VAs there. | reasoning, not testable |
| **glibc `setcontext` to enter the guest** | Restores only C-ABI registers and deliberately **zeroes RAX** to return 0; also skips RFLAGS/R10/R11. Silently discarded the value the VMM supplied to complete an `in`. Guest entry now restores the full register file in asm. | debugged from a wrong result |
| **`sysenter` as a #UD probe** | On Intel it stays **legal in long mode** whenever `IA32_SYSENTER_CS` is non-zero (Linux sets it for compat), so it branches into the kernel instead of faulting. Use `ud2`. | crashed the test process |
| **Intercepting `pushfq`/`popfq` to virtualise IF** | Neither is privileged, so neither faults in ring 3. `pushfq` returns the *host's* real EFLAGS (IF always 1) and `popfq` silently drops IF. IOPL=3 would need `CAP_SYS_RAWIO`; making the stack non-writable would trap every push. IF has to be paravirtualised into guest memory instead (§6). | `start_kernel` WARN "Interrupts were enabled *very* early", `EFLAGS: 00010202` |
| **Reading guest console output from a userspace write to `/dev/console`** | printk reaches the 8250 by polling LSR, but the tty layer uses **interrupt-driven TX**, which never drains in this microVM. `/init` ran correctly and silently for four boot attempts. Log from guest userspace via **`/dev/kmsg`**. | `sleep 3` in `/init` shifted the halt timestamp while producing zero output |

---

## 5. The low-half kernel port

`kernel/lowhalf.sh` + `kernel/lowhalf-head64.py` + `kernel/lowhalf.config`.

### Layout
| region | stock | kvmu | PGD slot |
|---|---|---|---|
| kernel text (`__START_KERNEL_map`) | `0xffffffff80000000` | `0x40000000` (1GB) | 0 |
| modules | `0xffffffffc0000000` | `0x60000000`–`0x80000000` | 0 |
| fixmap (`FIXADDR_TOP`) | `0xffffffffff7ff000` | `0xbf7ff000` (top of 2–3GB) | 0 |
| cpu_entry_area | `0xfffffe0000000000` | `0xc0000000` (3–4GB) | 0 |
| guest user (`TASK_SIZE`) | `0x00007ffffffff000` | `0x8000000000`–`0x0ffffffff000` | 1–31 |
| direct map (`PAGE_OFFSET`) | `0xffff888000000000` | `0x100000000000` (16TB) | 32 |
| vmalloc | `0xffffc90000000000` | `0x200000000000` (32TB) | 64 |
| vmemmap | `0xffffea0000000000` | `0x300000000000` (48TB) | 96 |
| vsyscall | `0xffffffffff600000` | *removed* (`X86_VSYSCALL_EMULATION=n`) | — |
| espfix | `0xffffff0000000000` | *removed* (`X86_16BIT=n`) | — |

Keeping text under 2GB is what allows `-mcmodel=kernel` (which assumes text in
the **top** 2GB, i.e. negative addresses) to become `-mcmodel=small`.
Kernel and userspace stay in **one** address space with a moved split point, so
`copy_from_user` still works by plain dereference.

The whole kernel-text side of the layout is squeezed into **PGD slot 0** because
`-mcmodel=small` leaves no choice, and that slot is shared verbatim by every
process. Guest userspace therefore starts at **512GB** — the first slot above it
— which makes guest images **PIE-only** and makes the `mmap_min_addr` floor
load-bearing rather than advisory (see bug 4 below).

### Assumptions the port had to fix
1. **`__phys_addr_nodebug` carry-flag trick** (`page_64.h`) — uses
   `y = x - __START_KERNEL_map; x > y ?` to tell kernel-text from direct-map
   addresses, which only works because the base is a huge *negative* constant.
   With a small positive base it silently returns wrong physical addresses.
   Replaced with an explicit range test.
2. **`CONFIG_PVH`** — its statically built `init_top_pgt` places PGD entries with
   `.org` at fixed slots. Relocation drops `L4_START_KERNEL` from **511 → 0**,
   below `L4_PAGE_OFFSET` (273 → 32), and `.org` cannot rewind. Disabled; the
   non-PVH path builds the top PGD at runtime and relocates cleanly.
3. **`CONFIG_IA32_EMULATION`** — the 32-bit vDSO inherits `KBUILD_CFLAGS` and
   upstream filters only `-mcmodel=kernel`, so our `-mcmodel=small` reaches
   `cc1 -m32`, which rejects it. Disabled.
4. **Five hard-coded "kernel owns the top slot" sites in `head64.c`** (lines 224,
   229, 325, 535, plus the identity-mapping collision). The fatal one:

   ```c
   p = pgd + pgd_index(__START_KERNEL_map);      /* slot 0 for us */
   ...
   i = (physaddr >> PGDIR_SHIFT) % PTRS_PER_PGD; /* also 0 */
   pgd[i + 0] = (pgdval_t)pud + pgtable_flags;   /* clobbers the kernel map */
   ```
   Stock those are slots 511 and 0 — distinct. Low-half, text at 1GB and the load
   address at 16MB are both in the first 512GB. Fixed by reusing
   `level3_kernel_pgt` on collision: identity needs PUD slot 0, the kernel
   occupies PUD slot 1, so they coexist in one table. The duplicated `+1` entries
   upstream are explicitly defensive against wraparound, so they are skipped when
   they would collide.

   Every replacement derives its index from `__START_KERNEL_map` and reduces to
   the upstream constant on a stock layout.

Encouraging: `L3_START_KERNEL = pud_index(0x40000000)` = 1 relocates *by itself* —
`level2_kernel_pgt` lands at PUD slot 1 covering 1–2GB, exactly where text lives.

### The four bugs that stood between "relocates" and "boots"

**1. `-mcmodel=small` silently moved the stack-protector canary to `%fs`.**
The triple fault with no output. GCC picks the canary's segment from the *code
model* — `CM_KERNEL` implies `%gs`, everything else implies `%fs` (the glibc TLS
convention) — and `arch/x86/Makefile` never states this for x86-64, it relies on
the default. So every one of ~8000 canary loads became `mov %fs:0x28,%rax` while
`head_64.S` only ever loads `MSR_GS_BASE`. First canary read dereferenced linear
address `0x28` and the CPU triple-faulted in `set_intr_gate`, long before any
console existed. Fix: pin it back with
`-mstack-protector-guard-reg=gs -mstack-protector-guard-offset=40`.
*Check after any rebuild:* `objdump -d vmlinux | grep -c 'mov *%fs:0x28'` must be 0.

**2. The fixmap is the one kernel region with no relocatable base.**
It hangs off `VSYSCALL_ADDR` (`0xffffffffff600000`), which is ABI and cannot
move, so `dmi_setup` faulted on `0xffffffffff200000`. But head_64.S links
`level2_fixmap_pgt` into `level3_kernel_pgt[pud_index(__START_KERNEL_map) + 1]`,
so the fixmap's real home is "the PUD slot above kernel text". Redefining
`FIXADDR_TOP` that way keeps `pmd_index(FIXADDR_TOP) == FIXMAP_PMD_TOP == 507`
and still evaluates to the upstream constant on a stock layout.
`CPU_ENTRY_AREA_BASE` got the next slot up (it shares kernel text's PGD entry,
which `set_pte_vaddr()` requires to already exist).

**3. `CONFIG_EXPERT` was why vsyscall "refused to turn off".**
Both `X86_VSYSCALL_EMULATION` and `X86_16BIT` are `bool "..." if EXPERT`, so
without `CONFIG_EXPERT=y` they silently revert under `make olddefconfig`. This
matters beyond the vsyscall page itself: `VSYSCALL_PAGE` is computed as
`(FIXADDR_TOP - VSYSCALL_ADDR) >> PAGE_SHIFT`, which poisons the whole fixmap
enum once `FIXADDR_TOP` is a low-half address. Dropping `X86_16BIT` also removes
`X86_ESPFIX64`, which claims PGD slot -2 for itself.
*Also do not set `CONFIG_LEGACY_VSYSCALL_NONE`* — it is a choice **under**
`X86_VSYSCALL_EMULATION`, so selecting it turns the emulation back on. That was
the original mistake.

**4. `KERNEL_PGD_BOUNDARY`, and why the mmap floor is a correctness invariant.**
`pgd_ctor()` seeds every new process page table with one *contiguous* run of PGD
slots starting at `pgd_index(PAGE_OFFSET)`. Upstream that is safe because kernel
text sits above the direct map. Here `-mcmodel=small` forces text into PGD slot
**0**, far below the direct map at 16TB, so the upstream range would leave every
process without a mapping for the kernel it is about to trap into. Start the
clone at whichever region comes first.

That makes PGD slot 0 — kernel text, fixmap, cpu_entry_area, in a
`level3_kernel_pgt` that **every process shares** — and so a user mapping below
512GB installs itself in the shared table and is freed by `free_pgtables()` when
that process exits, taking the kernel's page tables with it. Upstream treats
`mmap_min_addr` as hardening and lets `CAP_SYS_RAWIO` through; here it is a
correctness invariant, so `cap_mmap_addr()` is patched to have no override.
Observed before the fix, from the one non-PIE `ET_EXEC` the kernel carries
internally:
```
bpfilter_umh[124]: segfault at 4018c0 ip 00000000004018c0
BUG: non-zero pgtables_bytes on freeing mm: -8192
reboot: System halted
```
`CONFIG_BPFILTER` is now off, but the `cap_mmap_addr()` patch is the real fix —
any privileged guest process could otherwise do the same thing.

---

## 6. WHERE WE ARE RIGHT NOW

**Unmodified Firecracker runs on kvmu and boots the guest into kernel C code.**
The remaining work is guest bring-up debugging, not architecture.

```
bare metal (no nested virt exposed to the guest)
└── ordinary cloud VM          <- no /dev/kvm, unprivileged
    └── kvmu                   <- our userspace "KVM"
        └── Firecracker        <- unmodified, recompiled against the facade
            └── microVM        <- Linux boots to completion, unpacks the
                                  initramfs, dies entering /init  **** WE ARE HERE
```

| piece | state |
|---|---|
| low-half guest kernel | **boots to PID 1** on real KVM |
| direct execution + trap-and-emulate | **working** |
| shadow MMU | **working**, drives a real kernel's demand paging |
| MMIO exits | **working** |
| exception reflection + `iret` | **working** — a real Linux #PF handler ran under it |
| interrupt injection, LAPIC/PIT/PIC/IOAPIC | **working**, all in-kernel |
| KVM object model + `[patch]` facade | **working** — FC starts a microVM |
| CPUID (one synthetic table, `set_cpuid2` applied) | **working** — 51 queries/boot, `GenuineIntel` |
| **guest serial console** | **working** — early printk flows, via the completion protocol |
| guest reaches `setup_arch` → `mm_init` → `sched_init` | **working** |
| guest-observable IF (paravirt IF word) | **working** — the WARN is gone |
| guest reaches `rcu_init`, `console_init`, `setup_local_APIC` | **working** |
| guest clock: `kvmu-tick` thread + run-loop advance | **working** — TSC calibrated from the PIT |
| CPUID subleaf enumeration | **working** — indexed leaves terminate |
| `int3` reflected as #BP; `stac`/`clac` + SMAP AC override | **working** |
| shadow invalidation (`invlpg`, CR0/CR3/CR4) | **working** — was silently a no-op |
| ACPI/MADT, symmetric I/O mode, I/O APIC timer routing | **working** |
| TSC frequency via CPUID 0x15/0x16, measured from the host | **working** |
| oops output (`Code:` bytes) | **working** — low-half `maccess.c` fix |
| **guest kernel boots to `/init`** | **working** — 210 log lines, initramfs unpacked |
| **entry into guest userspace** | **blocked** — the next task, see below |
| `irqfd`/`ioeventfd` pumping | registration only, no poller |
| guest-userspace entry (SUD + FS base) | primitive validated, not wired in |
| PKU isolation | not started — bring-up only, not for untrusted guests |

### Next step — enter guest userspace

The kernel side is done. What remains for the Definition of Done is the handoff
to `/init`, and both halves of it are already built and validated in isolation
(§3, "Segment bases" and `scripts/probe-primitives.c`); they have simply never
been connected, because until now nothing ever reached userspace.

1. **Syscall User Dispatch.** A guest-userspace `syscall` must arrive as `SIGSYS`
   rather than executing against the *host* kernel. The primitive is measured and
   works in all three target environments. Remember it is a **trap**: `syscall`
   has already advanced RIP and left the return address in RCX, so unlike the
   privileged-instruction path RIP must not be rewound.
2. **FS base.** Tracked in `sregs` today but deliberately *not* applied, because
   FS is where the **host's** TLS lives and a guest FS base makes the signal
   handler fault on its first libc call. The handler has to restore the host FS
   in RIP-relative asm before any Rust runs. GS is already handed to the guest
   outright and is the working model for this.
3. **CPL.** `user: false` is currently hard-coded at the fault-translation call
   site; guest userspace has to be distinguished so the shadow MMU applies user
   permissions, SMEP and SMAP correctly. The stac/clac work above already put the
   AC half of that in place.

Only then is the remaining list worth touching: `irqfd`/`ioeventfd` pumping for
virtio, and PKU isolation (bring-up only — not for untrusted guests).

Reproduce the whole thing with `scripts/fc-build-patched.sh`. Note the two host
prerequisites it documents: the build deps (`libclang-dev`, `cmake`,
`libseccomp-dev`) and `sudo sysctl -w vm.mmap_min_addr=4096`.

---

### Two entry-path bugs the shadow MMU exposed

Both were invisible without paging, because the guest previously ran unpaged in
the arena and could never fault on entry.

**1. `on_signal` gated on `arena.contains(rip)`.** Under paging the guest's RIP
is in the *shadow window*, not the arena, so every guest fault was declined,
`SIG_DFL` restored, and the process killed. The gate now also accepts RIP in the
shadow window, and RIP inside the entry trampoline *provided the faulting
address is a guest address* — which preserves the original point of the gate,
that a genuine host bug must still crash us instead of being absorbed.

**2. `on_trap` unconditionally did `self.regs.load_from(uc)`.** That is right for
a trap in guest code, but `kvmu_guest_enter` pushes the guest RIP onto the
*guest* stack, which under demand paging may not be shadowed yet. On that fault
the ucontext holds trampoline state, so the capture overwrote `self.regs.rip`
with the address of the faulting `pushq`. On resume:

```
pushq 128(%rdi)   ; pushes self.regs.rip -- now the address of this instruction
movq  40(%rdi), %rdi
ret               ; pops it straight back into RIP
```

RSP is decremented then incremented, so it never moves and the page is already
mapped: a two-instruction infinite loop that **never faults again**. It showed up
as a silent hang at 100% CPU with exactly one fault logged. Faults inside the
trampoline now service the page without touching either register file.

## 7. Roadmap

1. ~~**Shadow MMU**~~ — **done** (§3).
2. ~~**MMIO exits**~~ — **done** (§3).
3. ~~**Exception reflection + interrupt injection**~~ — **done** (§3).
4. ~~**Segment bases**~~ — **done** (§3) for GS. FS is tracked but not applied;
   guest userspace will need it, along with restoring host FS in asm at the top
   of the signal handler.
5. ~~**irqchip**~~ — LAPIC, PIT, 8259 PIC and I/O APIC all **done** (§3), all
   in-kernel. Remaining from this item: `irqfd`/`ioeventfd`, which are thin over
   `raise_gsi()` once the ABI exists.
6. **KVM ABI** — object model, capability gate and run-loop semantics **done**
   (§3). Remaining: `kvm_bindings` type translation and the state
   getters/setters snapshotting needs.
7. ~~**Firecracker integration**~~ — **done** (§3). `crates/kvm-ioctls-kvmu/`,
   swapped in with a Cargo `[patch]`; Firecracker's source is untouched. (seccomp-user-notify, returning a **memfd** from
   `KVM_CREATE_VCPU` so the kernel serves the `kvm_run` mmap natively, is the
   fallback for a truly unmodified binary.)

   **Constraint the shadow MMU adds:** guest RAM must be **file-backed and
   shared** (a `memfd`), because shadowing aliases each frame at a second
   address and private anonymous memory cannot be aliased. The integration layer
   has to arrange that when the VMM registers its memory slots.
8. **PKU isolation** — `pku`/`ospke` are present. Both guest kernel and guest
   userspace run in ring 3, so the U/S bit can no longer separate them; one
   `wrpkru` (~20 cycles, no TLB flush) restores the boundary. **Until this
   exists, the guest is not isolated — bring-up only, not for untrusted code.**

---

## 8. Environment & how to reproduce

```bash
cargo test --release                    # 20 tests
cargo run --release --bin kvmu-demo     # native guest execution demo

scripts/make-test-vm.sh                 # KVM VM, nested virt OFF -> no /dev/kvm
scripts/probe-primitives.c              # the four interception mechanisms
scripts/probe-segrebase.c               # the segment-base dead end
scripts/fc-boot.sh                      # Firecracker boot via HTTP API
scripts/fc-tryboot.sh <vmlinux> <tag>   # boot a kernel, dump serial log

# guest-kernel bring-up
gcc -O2 -o $KVMU_DIR/kvmboot scripts/kvmboot.c
$KVMU_DIR/kvmboot <vmlinux> [-t]        # -t = single-step + RIP ring buffer
scripts/make-initramfs.sh                      # PIE (Alpine) initramfs
scripts/fc-tryboot-initrd.sh <vmlinux> <initramfs> <tag>   # boot all the way to PID 1
```

Kernel work (large; lives **outside** the repo, in `$KVMU_DIR`, default
`~/.cache/kvmu-kernel` — deliberately not `/tmp`, see §9):
```bash
docker build -t kvmu-kbuild kernel/     # host lacks bison/flex/libelf & sudo
# source: linux-6.1.tar.xz from cdn.kernel.org
# config: s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.10/x86_64/vmlinux-6.1.102.config
kernel/lowhalf.sh $KVMU_DIR/linux-6.1
python3 kernel/lowhalf-head64.py .../arch/x86/kernel/head64.c
cat kernel/lowhalf.config >> .config && make olddefconfig && make -j16 vmlinux
```

`lowhalf.sh` is idempotent-by-failure: every patch asserts on its search string
and aborts if the kernel source has drifted. Run it exactly once on a clean tree.

Artifacts in `$KVMU_DIR`: `vmlinux-lowhalf-boots` (boots to PID 1) and
`initramfs.cpio.gz`. A stock `vmlinux-baseline` is worth rebuilding as a
reference whenever the low-half image misbehaves — build it from `fc-6.1.config`
with none of the `kernel/` patches applied.

---

## 9. Gotchas worth remembering

* **`SIGSYS` from SUD is a trap, not a fault** — `syscall` already advanced RIP
  (return address in RCX). Do **not** skip forward. The `SIGSEGV`
  privileged-instruction path is the opposite: RIP still points at the
  instruction. Getting this backwards jumps mid-instruction.
* **A signal handler running with a guest FS base must restore FS via
  RIP-relative asm before touching libc** — TLS lives in FS, so the handler
  double-faults otherwise.
* **Firecracker enters the guest already in 64-bit long mode** with page tables
  at `0x9000`/`0xa000`/`0xb000`. No real mode, no BIOS, no 16/32-bit bring-up to
  emulate. Legacy PIO is only the 8250 UART at `0x3f8` and i8042 at `0x60`.
* **Firecracker treats `Hlt` and `Shutdown` exits as errors** — real KVM parks a
  halted vCPU internally, so kvmu must too.
* **KVM's read exits are completed through the shared buffer, not by a call.**
  For `KVM_EXIT_IO` *in* and `KVM_EXIT_MMIO` read, the VMM answers by writing
  into `kvm_run`'s data buffer and KVM applies it to the guest on the next
  `KVM_RUN`. A facade that emits the exit but never writes the answer back looks
  perfectly correct and hangs the guest: ours spun on the UART's line-status
  register at port `0x3FD` forever, printing nothing, because it never learned
  the transmitter was ready. Write exits have no completion — do not arm one.
* Firecracker's JSON config requires a `drives` key even when empty.
* The build container's `sh` is dash — **no `time` builtin** (silently ate a build).
* Container-created files are root-owned on the host; run edits inside the container.
* **Kernel artifacts must not live in `/tmp`.** A reboot wiped the entire build
  tree, the booting `vmlinux`, and every serial log mid-project. They now live in
  `$KVMU_DIR` (default `~/.cache/kvmu-kernel`); the scripts honour that variable.
  The loss cost nothing in the end only because `kernel/` reproduces everything
  from a pristine tarball — which is the real reason to keep it that way.
* **`-mcmodel` silently changes the stack-protector segment.** GCC picks `%gs`
  for `CM_KERNEL` and `%fs` otherwise, and arch/x86/Makefile never states it for
  x86-64. Any change to the kernel's code model must re-pin it.
* **A signal handler must not assume the trapped context is the guest's.** A
  fault taken inside `kvmu_guest_enter` carries trampoline state, not guest
  state; capturing it into `Vcpu::regs` corrupts the register file (§6).
* **A primitive with no callers is not a working feature.** `Shadow::invlpg()`
  and `Shadow::flush_all()` were both implemented, unit-tested and described in
  this file as working, while nothing in the instruction path ever called them.
  The unit tests passed because they called the MMU directly. When a subsystem is
  documented as working, check what *invokes* it, not just that it exists.
* **An asynchronous kick must be treated more carefully than a fault.** It can
  land anywhere the vCPU thread happens to be, including inside another signal
  handler and inside our own trampolines, where the ucontext is not the guest's.
  Block it in `sa_mask` and accept it only when RIP is genuinely guest code.
* **A CPUID leaf that ignores its subleaf must not answer for one that does not.**
  Guests enumerate subleaf-indexed leaves until one reads back zero; answering
  from the leaf's first entry turns enumeration into an infinite loop.
* **`int3` is a kernel mechanism, not a debugger artefact.** `text_poke_bp()`
  uses it to patch alternatives and static keys, so `SIGTRAP` has to be handled
  during ordinary boot. Like SUD's `SIGSYS` it is a *trap* — RIP is already past
  the instruction and must not be rewound.
* **`mmap` is signal-handler safe; the Rust heap is not.** The shadow-MMU fill
  path is deliberately allocation-free for this reason.
