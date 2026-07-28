# PROGRESS — living log

**Keep this file updated.** It is the handoff document: what we're building, what
works, what is a proven dead end, exactly where we are stuck, and what to do
next. A new session should be able to read this file and resume without
re-deriving anything.

Last updated: 2026-07-27 (**DEFINITION OF DONE REACHED.** Unmodified Firecracker runs on kvmu with no `/dev/kvm`; the guest kernel boots to completion, `/init` runs busybox under musl with working fork/exec and filesystem, and the machine shuts down cleanly. See §6.)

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

**DONE.** A default build boots the guest kernel to completion, execs `/init`,
and runs it to a clean shutdown -- see §6 for the transcript and §3 for how each
piece got there.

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

### An idle vCPU must not produce an exit *at all*

The guest reached `default_idle` and halted — a completely normal boot doing
exactly what it should — and Firecracker killed the VM. `VcpuFd::run()` parked
the vCPU (correctly) and then returned `VcpuExit::Unknown`, and Firecracker's
exit match has no arm for it:

```rust
// firecracker src/vmm/src/vstate/vcpu.rs
Err(ref err) => match err.errno() {
    libc::EAGAIN => Ok(VcpuEmulation::Handled),   // <- the escape hatch
    ...
// and every unmatched VcpuExit variant:
//   "Unexpected kvm exit received: Unknown"  -> fatal
```

Real KVM blocks *inside* `KVM_RUN` for an idle vCPU and never hands the VMM an
exit for one. There is no exit variant that is safe to return here — `Hlt` and
`Unknown` are equally fatal. The honest answer is **`EAGAIN`**, which Firecracker
already maps to "handled, call me again", and which is what a VMM sees when
`KVM_RUN` is interrupted with nothing to report. `run()` now sleeps 200µs and
returns that. The three tests that encoded the old contract were updated to
assert the new one.

This is worth remembering as a category: *the facade can be wrong by returning a
value that is merely unhandled rather than incorrect.*

### **The guest kernel boots to completion and runs `/init`**

```
[    0.349985] Freeing unused kernel image (initmem) memory: 1564K
[    0.365830] Write protecting the kernel read-only data: 16384k
[    0.376153] Freeing unused kernel image (text/rodata gap) memory: 2044K
[    0.381134] Freeing unused kernel image (rodata/data gap) memory: 116K
[    0.383669] Run /init as init process
```

`mark_readonly()` completed — which is a page-table exercise of its own and only
works because shadow invalidation now does — and the kernel handed control to
userspace. This is the last line the kernel prints before `/init` is the running
program.

### Guest userspace interception — built

The containment gap is closed: a guest-userspace `syscall` no longer reaches the
host kernel.

* **Syscall User Dispatch is armed**, per-thread, lazily on the first
  `Vcpu::run()` — the same trap the CPUID-faulting comment warns about, since
  arming it where the vCPU is *constructed* leaves the thread that actually runs
  the guest without it. The selector is held at BLOCK only while guest ring 3
  executes (`arm_sud()`), and the trap handler drops it to ALLOW as its very
  first action.
* **The SUD exempt range is the signal restorer's page.** This is the wrinkle the
  probe in `scripts/probe-primitives.c` never hit: we resume the guest by
  *returning from the handler*, and that runs `rt_sigreturn`, which is itself a
  syscall. With the selector already back at BLOCK, every resume would recurse
  straight into `SIGSYS`. The restorer address is read back from the kernel with
  a raw `rt_sigaction` (glibc's `struct sigaction` does not expose it).
* **`syscall` is reflected into the guest kernel** exactly as hardware does:
  RCX←RIP, R11←RFLAGS, RIP←LSTAR, RFLAGS masked by SFMASK, CS/SS from STAR, CPL 0.
  SFMASK's IF bit has to be applied by hand because IF is virtual here.
* **`sysret` is implemented** (RIP←RCX, RFLAGS←R11, CS/SS from STAR[63:48], CPL 3);
  it was previously reported as an unknown instruction.
* **CPL is tracked** across `iret` (from the selector's RPL), `sysret`, `syscall`
  and interrupt delivery, and the shadow MMU's `user:` now comes from it instead
  of being hard-coded `false`.
* **`ltr` is decoded** (register form; Linux never uses the memory form) and the
  TSS base is read out of the guest's GDT, so `deliver_vector` can do the
  **ring 3 → ring 0 stack switch** from TSS RSP0. Without it, an interrupt taken
  in guest userspace would push its frame onto the *user* stack.

### A real signal-safety bug, found via a core dump

The process was dying with `SIGBUS` inside `__memmove_avx_unaligned_erms`, called
from our own signal handler. `coredumpctl` named the culprit:

```
#0  __memmove_avx_unaligned_erms (libc.so.6)
#1  kvmu::vcpu::debug_enabled
```

Every `KVMU_DEBUG` check was `std::env::var_os(...)`, evaluated **on the fault
path, inside the signal handler** — and `var_os` takes a lock and allocates.
That is precisely the §9 gotcha ("`mmap` is signal-handler safe; the Rust heap is
not"), hiding in the diagnostics rather than in the engine. The flag is now a
plain `AtomicBool`, published once from `Vcpu::run()` in host context, with **no
lazy path** — a first attempt that merely *cached* the lookup still crashed,
because the one-time initialisation could still land in a handler.

### UMIP: `sgdt`/`sidt`/`sldt`/`str`/`smsw` can never be intercepted here

Not visible from inside the process at all — it only shows up in the **host's**
kernel log:

```
umip: fc_vcpu 0[405263] ip:410258e1: SGDT instruction cannot be used by applications.
umip: fc_vcpu 0[405263] ip:410258e1: For now, expensive software emulation returns the result.
```

The host CPU has UMIP, so those five instructions `#GP` in ring 3 — and the
**host kernel emulates them in its own `#GP` handler and returns the host's
values** before any signal reaches us. kvmu's decoder has arms for all five, and
they are dead code on such a host: the guest silently reads the *host's* GDT/IDT
limit and base.

The guest RIP above is `native_load_tr_desc()`, which does `native_store_gdt()`
and compares the result against its own fixmap GDT. Here that is benign — the
comparison simply fails and it falls through to `ltr` — but it is luck, not
design. Anything that *uses* the returned descriptor would be reading host state.
There is no interception fix for this: it must be removed from the guest, which
is what `kernel/lowhalf.sh` already exists to do.

### CPL is paravirtualised now — the transition cannot be observed otherwise

kvmu assumed it would see the guest enter ring 3 because it intercepts `iret`.
It does not. **`iretq` to a CS with RPL 3 does not fault**: host CPL is already
3, so a guest kernel returning to guest userspace is a *same-privilege* return
and executes natively. (Kernel-to-kernel `iret` *does* trap, because returning
to RPL 0 is illegal at CPL 3 — only the userspace direction is invisible.) The
instrumentation was unambiguous: `sregs.cpl` never left 0, so SUD never armed,
the shadow MMU always filled `user: false`, and the TSS stack switch never ran.

The fix is the same admission the IF fix made, and reuses the same machinery:
**the guest publishes its ring**. `struct kvmu_pv_irq` gained a third field, and
`kernel/pvirq.py` now patches the two hooks Linux already calls on every
kernel/user boundary — `arch_exit_to_user_mode()` and
`arch_enter_from_user_mode()` in `arch/x86/include/asm/entry-common.h`. Both are
`__always_inline` and cost one store. kvmu reads it through `Vcpu::cpl()`, and
writes it for the transitions it performs itself (interrupt delivery out of
ring 3, reflected `syscall`), so both sides stay in step.

Two approaches were tried first and rejected; both are recorded so they are not
retried blind:

| approach | why it failed |
|---|---|
| **Keep SUD armed for all guest code.** The guest kernel never executes `syscall`, so nothing is lost. | Broke the tests with `SIGSYS: bad system call`. Host code runs on the vCPU thread between the handler and the guest, and trapping *its* syscalls kills the process outright. The offending syscall was never located — SIGSYS then hits `SIG_DFL`, leaving no handler frame. Still the simplest design if someone finds it. |
| **Derive CPL from `swapgs`**, which *is* privileged, does trap, and which Linux brackets every kernel/user boundary with. | Elegant and wrong. A single unpaired `swapgs` inverts the sense permanently; SUD then arms while host code runs and the process dies on its next syscall. Cost 27 tests. A comment at `Insn::Swapgs` records this. |

A third option — classify by faulting RIP, since guest kernel text
(`[0x40000000, 0x80000000)`) and guest userspace (`[512GB, 16TB)`) are disjoint —
was not tried: it bakes the guest's memory layout into kvmu, which is exactly the
coupling `lowhalf.sh` exists to keep in one place.

**The SUD exempt range is solved and worth keeping.** We resume the guest by
*returning from the signal handler*, and that runs `rt_sigreturn` — itself a
syscall — so an armed selector would make every resume recurse into `SIGSYS`.
The exempt range is the page holding the signal restorer, read back from the
kernel with a raw `rt_sigaction` (glibc's `struct sigaction` does not expose
`sa_restorer`). Verified: `SUD enable=true restorer=0x7d3d6ca45330
exempt=[0x7d3d6ca45000,+0x1000)`. `scripts/probe-primitives.c` never hit this
because it resumed by advancing RIP rather than re-entering a guest.

### **The `SIGBUS` was self-inflicted: `RFLAGS.AC` must be virtual**

Every crash since `stac`/`clac` were added traced back to one line. `si_code`
from the core told the story: **`BUS_ADRALN`**, an *alignment-check* fault, not a
memory error.

The `stac` emulation did `self.regs.rflags |= RFLAGS_AC`, and `resume()` writes
the register file straight into the `ucontext`. The host runs with `CR0.AM` set,
so a real `RFLAGS.AC` turns on x86 alignment checking for **everything that
executes next** — the guest, and kvmu's own signal handler, whose optimised Rust
does misaligned stack stores (`mov %eax,0x1e(%rsp)`). The first
`stac`-bracketed `clear_user()` — `padzero()` zeroing `/init`'s BSS — therefore
killed the process, and the crash reporter died the same way trying to report it.

AC is now virtual (`Sregs::ac`), exactly like IF, and `Regs::store_to` masks bit
18 out of the EFLAGS it writes as a backstop.

**The other half of the same fix**: Linux's `do_user_addr_fault()` treats
"SMAP on, supervisor access, and `regs->flags & X86_EFLAGS_AC` clear" as a SMAP
violation and oopses *without even consulting the exception table*. So the
virtual AC has to be spliced into the RFLAGS pushed on the exception frame, or a
perfectly ordinary `clear_user()` fault kills the guest instead of being fixed
up. `deliver_vector` now splices AC alongside IF, and `iret` restores it.

That took the guest from a host `SIGBUS` to a clean guest oops to no oops at all.

### CPL: the guest's word *and* the live GS half

Publishing CPL from `arch_exit_to_user_mode()` alone was not enough, and the
failure was instructive:

```
BUG: unable to handle page fault for address: 000010003ea06004
#PF: user read access in kernel mode        <- "user" is *our* mistake
RIP: common_interrupt_return+0x34           <- mov %gs:0x6004,%rsp
```

The C hook publishes "going to userspace", but several instructions of
`entry_64.S` still run afterwards and touch per-CPU data through `%gs`. Believing
the hook alone makes those *kernel* accesses look like user accesses, and the
shadow MMU rejects them against a supervisor page.

`swapgs` is the last instruction before `iretq`, and it *is* privileged, so it
traps. CPL is now `published_ring == 3 && user_gs`: the guest supplies the
intent, `swapgs` supplies the instant. (Deriving it from `swapgs` *alone* was
tried earlier and reverted — one unpaired `swapgs` inverts the sense for good.)

### Two more real bugs on the way through

**The signal trampoline made a syscall before SUD was disarmed.**
`kvmu_signal_trampoline` restores the host FS base with `arch_prctl` *before*
tail-calling `on_signal`. With SUD armed that syscall traps straight back into
the trampoline and recurses until the process dies (`SIGSYS`). The trampoline now
clears the selector as its very first instruction — a plain byte store, no
syscall of its own.

**Interrupt delivery must enter ring 0 before it touches anything.** Hardware
switches privilege first, so reading the TSS and pushing the interrupt frame are
*supervisor* accesses. Setting `cpl = 0` after the pushes meant they were checked
as user accesses and injection failed with a permission violation on the entry
stack.

### `TSS.RSP0` was correct — the real bug was the pushed CS

`rsp0` reading back equal to `tr_base` looked wrong and was not. `cpu_init()`
says so outright:

```c
	/*
	 * sp0 points to the entry trampoline stack regardless of what task
	 * is running.
	 */
	load_sp0((unsigned long)(cpu_entry_stack(cpu) + 1));
```

and `struct cpu_entry_area` is `gdt[PAGE_SIZE]`, then `entry_stack_page`, then
`tss` — so the top of the entry stack *is* the address of the TSS. Checking the
guest source before "fixing" it saved the wrong repair.

The failing address, `0x100001ff8`, is in the `gdt` page, which that struct
comments as "a **read-only guard page**" below the entry stack. So this was an
entry-stack **overflow**, i.e. a fault loop. The trace showed it exactly: 28
identical injections of `#PF` at `cr2=0x1ad00`, from guest RIP
`exc_page_fault+0x15`:

```asm
	mov    %cr2,%r13
	mov    %gs:0x1ad00,%rax      <- faults, reported at 0x1ad00
```

A `%gs:`-relative per-CPU read faulting *at the offset itself* means the GS base
was **0** — the user GS, not the kernel one. Linux's `error_entry` decides
whether to `swapgs` with `testb $3, CS+8(%rsp)`: it looks at the CS **we
pushed**. And `sregs.cs` still held the kernel selector, because the guest
reaches userspace through an `iretq` that does not trap. So a genuine ring-3
fault was delivered with a frame claiming ring 0, the guest skipped its
`swapgs`, and `exc_page_fault` faulted on its first per-CPU access — forever.

`deliver_vector` now derives the user CS/SS from **STAR** when the fault comes
from ring 3 (`sysret` loads CS from `STAR[63:48]+16` and SS from `+8`, both RPL
3), which is where the guest itself keeps them.

### **Guest userspace runs**

```
user:true faults = 389      <- /init demand-paging its own text and data
RING3 deliveries = 89       <- ring 3 -> ring 0 stack switches, repeatedly
INJECTs          = 100      <- page faults reflected into the guest kernel
Exit::Syscall    = 0        <- LSTAR was set, so syscalls were *reflected*
```

with the guest executing at userspace RIPs (`0xf8df152xxxx`) under its own CR3
(`0x3016000`). `/init` is a real process, faulting in its pages, and the guest
kernel is servicing those faults on a properly switched kernel stack.

This is the first time guest userspace has executed under kvmu at all.

### The `hlt` mystery, solved: it was musl's TLS self-check

The `0xf4` at a userspace RIP was neither a decoder mis-split nor corrupted code.
Once `Insn::Hlt` raised `#GP` at CPL 3 instead of parking the vCPU, the guest
kernel delivered the fault to `/init` and printed the instruction bytes itself:

```
Code: ... 64 48 8b 2c 25 00 00 00 00   mov %fs:0x0,%rbp
          e8 34 7f 00 00               call ...
          48 39 e8                     cmp %rbp,%rax
          74 01                        je  +1
          <f4>                         hlt          <- taken only when they differ
          48 89 1d d6 a6 06 00         mov %rbx,...
```

That is musl checking its own thread pointer: read `%fs:0`, compare against the
value it installed, and deliberately crash if they disagree. They disagreed
because `%fs:0` was reading the **host's** TLS -- the FS base was tracked and
never applied.

Two things worth keeping from this: the `#GP` path is *correct* (the frame showed
`RIP: 0033:` and `RSP: 002b:`, and the guest ran `asm_exc_general_protection` ->
`get_signal` -> `do_group_exit` exactly as hardware would), and the ~30k port-I/O
exits that looked like a poll loop were simply the boot log going out one byte at
a time. Neither was a bug.

### The guest FS base — built, and why it is gated

The hard half already existed: `kvmu_signal_trampoline` restores the host FS base
from the alternate stack in RIP-relative asm *before any Rust runs*, which is
what makes this safe at all. What was missing was giving the guest its own base:
`Vcpu::set_host_fs_base()` now does that on guest entry and on every resume from
the trap handler, and hands the host's back on a VM exit.

Confirmed working: musl's TLS self-check **passes** -- the `hlt` is gone -- and
`/init` proceeds to issue a real `syscall`.

### **DEFINITION OF DONE — a fully booted Firecracker microVM**

Default build, no environment variables, no `/dev/kvm`:

```
[    0.507125] kvmu-init: ======== LOW-HALF GUEST USERSPACE IS ALIVE ========
[    0.529333] kvmu-init: uname: Linux (none) 6.1.0 #4 SMP PREEMPT_DYNAMIC x86_64
[    0.552934] kvmu-init: init pid=1 uid=0
[    0.570282] kvmu-init:   b33b2f5e000-b33b2ff7000 r-xp  /bin/busybox
[      ...   ] kvmu-init:   f9049b16000-f9049b6f000 r-xp  /lib/ld-musl-x86_64.so.1
[    0.870264] kvmu-init:   child 1: forked-ok-1
[    0.891377] kvmu-init:   child 2: forked-ok-2
[    0.912229] kvmu-init:   child 3: forked-ok-3
[    0.958446] kvmu-init:   tmpfs wrote 65536 bytes
[    0.996417] kvmu-init:   refused, as designed        <- non-PIE ET_EXEC, mmap floor holds
[    0.998359] kvmu-init: ======== DONE ========
[    3.054467] reboot: System halted
```

PID 1 is busybox under the musl dynamic linker. `fork`/`exec` work three times
over, the filesystem takes a 64KB write, the mmap floor still refuses a non-PIE
`ET_EXEC`, and the machine shuts down cleanly. One run services **5,475
user-mode faults** and **1,021 ring 3 -> ring 0 transitions**.

That is the Definition of Done from §1: unmodified Firecracker, a real microVM,
a real Linux guest booted into real userspace, on a host with no nested
virtualisation and no `/dev/kvm`.

### The last two bugs

**The FS switch had to stop being a syscall.** `arch_prctl(ARCH_SET_FS)` left a
window the timer tick reliably landed in: the handler it re-entered then ran host
code with the *guest's* FS base, faulted on its first TLS access, and did the
same thing again on the way out until the alternate stack was exhausted. Both
switches -- host base on entry, guest base on exit -- are now a single
`wrfsbase`, which the host supports (§3) and which no signal can be delivered
inside. The trampoline performs the outbound one as its literal last instruction
before `ret`.

**FSGSBASE must not be advertised to the guest.** With the bit set, Linux sets
its FS base with `wrfsbase` -- *unprivileged*, so it executes natively, never
traps, and `sregs.fs_base` silently goes stale. The next resume then installed
the stale value over the guest's own, and musl's next `%fs:0` read faulted at
address 0. Clearing the bit makes Linux use `wrmsr(MSR_FS_BASE)`, which is
privileged and which kvmu already tracks.

This is the same lesson as `pushfq` and `iretq`, arriving a third time from a new
direction: **prefer the path you can observe.** Advertising a feature to the
guest is not free -- it can remove your own interception point.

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
| **`rdfsbase` in the signal trampoline to track the guest's FS base** | The trampoline is entered for *every* signal, including ones taken when FS is already the host's, so it cannot tell "the guest's base" from "the base a previous swap installed". Superseded: the guest now declines FSGSBASE via `setup_clear_cpu_cap`, so there is no untrapped change to track. | 152 logged divergences; the first reads `seen=<host FS>` at a guest RIP |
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

## 6. WHERE WE ARE RIGHT NOW — **DONE**

**Unmodified Firecracker runs on kvmu and boots a real Linux microVM all the way
into userspace, on a host with no `/dev/kvm`.**

```
bare metal (no nested virt exposed to the guest)
└── ordinary cloud VM          <- no /dev/kvm, unprivileged
    └── kvmu                   <- our userspace "KVM"
        └── Firecracker        <- unmodified, recompiled against the facade
            └── microVM        <- Linux booted, /init ran, clean shutdown  <== DoD
```

A default run, no environment variables:

```
kvmu-init: ======== LOW-HALF GUEST USERSPACE IS ALIVE ========
kvmu-init: init pid=1 uid=0            (busybox, via /lib/ld-musl-x86_64.so.1)
kvmu-init:   child 1/2/3: forked-ok    (fork + exec)
kvmu-init:   tmpfs wrote 65536 bytes   (filesystem)
kvmu-init:   refused, as designed      (non-PIE ET_EXEC; the mmap floor holds)
kvmu-init: ======== DONE ========
[    3.054467] reboot: System halted
```

5,475 user-mode faults and 1,021 ring 3 -> ring 0 transitions in that run.
128 tests pass.

### The engine

| piece | state |
|---|---|
| direct execution + trap-and-emulate | **working** |
| shadow MMU, incl. `invlpg` / CR0-CR3-CR4 invalidation | **working** |
| MMIO exits, port I/O, KVM completion protocol | **working** |
| exception reflection, `iret`, ring 3 -> ring 0 stack switch via TSS | **working** |
| interrupt injection; LAPIC / PIT / PIC / I/O APIC | **working**, all in-kernel |
| guest clock (`kvmu-tick` + run-loop advance) | **working** |
| CPUID: synthetic table, subleaf enumeration, TSC leaves | **working** |
| KVM object model + `[patch]` facade; idle vCPU reports `EAGAIN` | **working** |

### The guest

| piece | state |
|---|---|
| low-half guest kernel | **boots to PID 1** on real KVM *and* under kvmu |
| paravirt IF, paravirt CPL (+ live GS half for the instant) | **working** |
| `RFLAGS.AC` virtual and spliced into exception frames | **working** |
| SUD; `syscall`/`sysret` reflection; user CS/SS from STAR | **working** |
| guest FS base via `wrfsbase`; FSGSBASE hidden from the guest | **working** |
| `stac`/`clac`, `int3` -> #BP, `hlt` at CPL 3 -> #GP, `ltr` | **working** |
| **`/init`: dynamic linking, fork/exec, filesystem, shutdown** | **working** |

### What this project established

Nearly all the hard-won knowledge is about **what cannot be intercepted**, and
the answer took the same shape four times: *some CPU state is invisible to a
ring-3 monitor, and the guest has to hand it over, or the feature has to be
hidden so the guest uses a path that traps.*

* `pushfq`/`popfq` are not privileged -> **IF** is paravirtualised.
* `iretq` to an RPL-3 CS does not fault when the host CPL is already 3 ->
  **CPL** is paravirtualised. (`swapgs` gives the instant, the guest's word the
  intent; neither alone suffices.)
* **FSGSBASE** advertised to the guest lets it set FS with an unprivileged
  `wrfsbase` we never see -> don't advertise it.
* **UMIP** makes the *host kernel* emulate `sgdt`/`sidt`/`sldt`/`str`/`smsw` and
  return host values before any signal reaches us -> no decoder arm can help.

Three bugs were self-inflicted and cost the most: `RFLAGS.AC` set for real
(which enabled alignment checking for kvmu's own handler), `std::env::var_os` on
the fault path (allocating inside a signal handler), and `Shadow::invlpg` /
`flush_all` having **no callers** while being implemented, tested and documented
as working.

Two facts about the harness: an exit the VMM merely *does not handle* is as fatal
as a wrong one, and "handler never entered" always means signal **delivery**
failed -- usually a second `SIGSEGV` while servicing the first.

### virtio pumping — `irqfd` and `ioeventfd` are live

Both were registered and then ignored: `register_irqfd` pushed `(fd, gsi)` onto a
list nothing polled, and `register_ioevent` recorded a triple nothing consulted.
Real KVM does both **in the kernel**, so a VMM never polls its own irqfds -- it
writes them and expects an interrupt to appear.

* **`ioeventfd`.** A guest write is matched against the registry *inside* kvmu:
  on a hit the eventfd is signalled and the guest resumes without an exit. That
  is the entire point -- virtio's queue-notify write becomes an eventfd wakeup
  for the device thread instead of a round trip out to the VMM and back.
* **`irqfd`.** A `kvmu-irqfd` thread polls the registered eventfds and asserts
  the corresponding GSI. It cannot route the interrupt itself: GSI -> vector is
  the I/O APIC's job and the I/O APIC belongs to the vCPU thread. So it sets a
  bit in a new lock-free `GsiLine` and kicks, and the vCPU drains it in
  `advance_clock()` -- the same split the timer already uses, and for the same
  reason.

Two details that are easy to get wrong and are handled:

* **`datamatch: 0` is a real value**, not "no datamatch" -- virtio queue 0
  exists. `kvm-ioctls` distinguishes them by the *type*: `NoDatamatch` is a
  zero-sized type, so `size_of::<T>() == 0` means the flag is clear. The facade
  mirrors that exactly and the registry stores an `Option<u64>`.
* **PIO and MMIO addresses are separate spaces.** The facade was collapsing
  `IoEventAddress::Pio` and `::Mmio` into one number; port 0x40 and GPA 0x40 are
  not the same thing.

Covered by two tests: an armed ioeventfd retires a matching write without any
exit reaching the VMM *and* signals the fd, and a non-matching datamatch still
produces the `MmioWrite`.

This is what a block device needs. It changes nothing for the current initramfs
boot, which has no virtio devices at all.

### **virtio-blk: a real disk-backed rootfs boots under kvmu**

`scripts/make-rootfs.sh` builds an ext4 image from the same userspace the
initramfs carries (no root needed: `mke2fs -d` populates through libext2fs, and
`CONFIG_DEVTMPFS_MOUNT=y` means the kernel creates `/dev` itself). Booting it
with `root=/dev/vda` under kvmu:

```
[    0.303508] virtio_blk virtio0: [vda] 131072 512-byte logical blocks (67.1 MB)
[    0.324180] EXT4-fs (vda): recovery complete
[    0.325197] EXT4-fs (vda): mounted filesystem with ordered data mode
[    0.472086] kvmu-init: ======== LOW-HALF GUEST USERSPACE IS ALIVE ========
[    0.732315] kvmu-init:   child 1: forked-ok-1
[    0.788580] kvmu-init: ======== DONE ========
[    2.808762] reboot: System halted
```

Mounting ext4 is the proof: it is real block I/O through the virtqueue, so the
**`ioeventfd` notify and the `irqfd` completion interrupt both work end to end**,
not just in unit tests.

**The kvmu fix this needed**: an `irqfd` GSI has to be offered to the **8259 as
well as the I/O APIC**. Which one is listening depends on how the guest booted --
a guest that parsed ACPI is in symmetric I/O mode, one booted `acpi=off` is in
virtual-wire mode on the PIC -- and a device interrupt offered only to the I/O
APIC is simply never delivered, so the first block request hangs for ever. This
is exactly the lesson the PIT tick taught earlier, arriving again.

#### Two guest-kernel findings, both of which reproduced on real KVM

Testing under stock Firecracker with `/dev/kvm` **first** was what kept these
from being mistaken for kvmu bugs. Neither is.

1. **`CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES` was missing.** Firecracker has no PCI
   and no device tree; it declares virtio devices on the kernel command line
   (`virtio_mmio.device=4K@0xc0001000:5`), and that option is what makes the
   driver parse them. Without it `VIRTIO_MMIO=y` still builds, the device is
   never probed, and the boot dies with `Cannot open root device "vda" ... error
   -6`. Now in `kernel/lowhalf.config`.

2. **ACPI and the legacy IRQ descriptors.** With ACPI parsed, the guest sees no
   PC-AT 8259 in Firecracker's MADT, so `nr_legacy_irqs()` is 0 and **no legacy
   IRQ descriptors are preallocated** (`preallocated irqs: 0`). `request_irq(5)`
   for the command-line virtio device then fails with `-EINVAL`, deep inside
   `virtio_find_vqs`, with no message of its own -- the only visible symptom is
   `probe of virtio0 failed with error -22`. Booting `acpi=off` restores the
   legacy path (`preallocated irqs: 16`) and everything works.

   Worth noticing the irony: this only became reachable **because** fixing shadow
   invalidation made ACPI parse correctly in the first place. Before that the
   guest was reading stale tables, concluded there was a PIC, and preallocated
   16 IRQs by accident.

Finding (2) was four rounds of instrumenting the guest driver to locate, because
every candidate call in `virtblk_probe` logs before returning `-EINVAL` and the
one that actually failed -- `virtio_find_vqs` -- does not.

### AMD: the paravirt handshake no longer needs CPUID

CPUID faulting is `arch_prctl(ARCH_SET_CPUID)`, backed by an **Intel** MSR
(`MSR_MISC_FEATURES_ENABLES`). There is no AMD equivalent, so on an AMD host
kvmu cannot intercept `cpuid` at all and the guest sees the *host* CPU. That was
fatal rather than cosmetic: with no signature leaf there is no handshake, no
paravirt IF, and the boot panics at the first `irqs_disabled()` check.

The handshake never actually needed CPUID. It now probes by writing the paravirt
word's physical address to MSR `0x4b564d20` and reading it back:

```c
	if (wrmsrl_safe(0x4b564d20U, pa))                 return;
	if (rdmsrl_safe(0x4b564d20U, &back) || back != pa) return;
	kvmu_pv_irq_on = true;
```

`wrmsr` is privileged on **every** x86-64 vendor, so this works on AMD. Both
accesses are the `_safe` variants: elsewhere an unknown MSR raises #GP, which the
exception table turns into an error return, and a hypervisor that silently
*ignores* unknown MSRs still fails the read-back. That is why the call had to
move after `idt_setup_early_handler()` — before it there is no #GP handler and
the fault would triple-fault instead of being fixed up.

Verified both ways with the same vmlinux: under real KVM the probe faults and the
guest takes the native `cli`/`sti` path; under kvmu it succeeds and the paravirt
path engages. Both boot the virtio-blk rootfs to `DONE` and halt.

**What AMD still needs**, and it is no longer fatal:

* The guest will see the **host's** CPUID, and **FSGSBASE becoming visible is
  the blocker.** This was attempted and reverted; what the attempt established
  is worth more than the code was:

  1. The obvious fix -- `rdfsbase` in the trampoline on every trap, so the
     tracked FS base cannot go stale however the guest set it -- **is not a
     drop-in**. Added on its own, with FSGSBASE still hidden, it broke the boot:
     `/init` died with `SIGSEGV` a few instructions in. The reason was not
     isolated before reverting, and it should be, because the idea is sound.
  2. Advertising FSGSBASE has a *second* consequence that the FS fix does not
     touch. Linux then also manipulates the **GS** base with
     `rdgsbase`/`wrgsbase` rather than `swapgs`, which breaks two things at
     once: kvmu programs the real GS base from `sregs.gs_base` on guest entry
     and would clobber whatever the guest set, and `swapgs` is the *timing* half
     of the CPL signal (see `Vcpu::cpl`). `/init` died with `SIGSEGV` within a
     few instructions of starting.

  So AMD needs three things together, not one: FS read back, **GS read back**,
  and a CPL signal that does not lean on `swapgs`. The paravirt word already
  supplies CPL *intent*; what `swapgs` provides is the exact instant, and that
  would need another source.
* XSAVE/AVX would also become visible. Worth re-testing rather than assuming
  broken: the host kernel saves and restores the full FPU state across signal
  delivery, so extended state may already survive a trap.

**ARM hosts are out of scope by design.** kvmu's premise is that guest ISA ==
host ISA so guest code runs natively; an ARM host running an x86-64 guest is
emulation, which is the thing this project exists not to do.

### **The AMD blocker is gone: the guest declines what kvmu cannot support**

The FS/GS problem had the wrong shape. Three attempts went into making kvmu
*observe* a base the guest changed behind its back (`rdfsbase` in the trampoline,
with and without advertising FSGSBASE); all three broke the boot and are in the
dead-ends table. The instrumented run showed why -- the trampoline is entered for
every signal, including ones taken when FS is already the host's, so it cannot
tell "the guest's base" from "the base a previous swap installed".

The answer is not to observe the change but to **prevent it**, and to do that
from the side that can:

```c
	setup_clear_cpu_cap(X86_FEATURE_FSGSBASE);
	setup_clear_cpu_cap(X86_FEATURE_XSAVE);   /* deps clear AVX with it */
	setup_clear_cpu_cap(X86_FEATURE_X2APIC);
```

in `kvmu_pv_irq_init()`, once the MSR probe has confirmed kvmu is present. The
guest simply declines the features kvmu does not implement. It runs long before
`identify_cpu()` applies `cpu_caps_cleared`, so the kernel never uses them.

**Why this matters more than it looks.** Hiding a feature in kvmu's CPUID table
only works where `cpuid` can be intercepted, and CPUID faulting is an
**Intel-only** capability -- on AMD the guest sees the host's bits no matter what
that table says. Declining from inside the guest needs nothing from the
hypervisor and holds on any vendor.

**Proven, not assumed**: FSGSBASE is now *advertised* in kvmu's CPUID -- the AMD
situation, deliberately reproduced on an Intel host -- and the guest boots the
virtio-blk rootfs to `DONE` and halts. The same vmlinux still boots on real KVM,
where the probe fails, the caps are never cleared, and the guest uses FSGSBASE
normally.

**This subsumes all three requirements** the previous section concluded AMD
needed. FS readback, GS readback and a CPL signal independent of `swapgs` were
all consequences of the guest using `wrfsbase`/`wrgsbase`; a guest that declines
FSGSBASE keeps using `wrmsr` and `swapgs`, which kvmu already intercepts.

**What is still true about AMD.** `cpuid` remains uninterceptable there, so the
guest sees the host's *values* -- family/model, brand string, cache topology --
and Firecracker's CPUID normalisation is bypassed. That is a fidelity gap, not a
structural one: nothing kvmu depends on for correctness rides on those any more.
Actually running on an AMD host is still untested; this removes the reason it
could not work.

### Dead end: reading the FS base back in the trampoline

Kept because the idea is superficially obvious and was tried three times.

| attempt | result |
|---|---|
| `rdfsbase` in the trampoline + advertise FSGSBASE | `/init` died with `SIGSEGV` almost immediately |
| `rdfsbase` in the trampoline, FSGSBASE still hidden | also broke the boot -- not a passive addition |
| instrument the divergence instead of guessing | found the reason |

152 divergences; the first is the whole answer:

```
FSDIV tracked=0x0            seen=0x797ce21ff6c0  sig=11 cpl=0 rip=0x415dfcff
FSDIV tracked=0x797ce21ff6c0 seen=0x0             sig=11 cpl=0 rip=0x41041708
```

`0x797ce21ff6c0` is the **host's** FS base, sampled at a *guest* RIP: some traps
reach the trampoline with FS already swapped, so the readback records the host's
base as the guest's and writes it into `sregs.fs_base`. The second line is that
corruption reflected back.

Superseded by the guest declining FSGSBASE, which removes the need to track a
base the guest can change without trapping at all.

### **Arch Linux boots under kvmu**

The real distro target, not a stand-in. `scripts/make-rootfs-arch.sh` exports
`archlinux:latest` and builds an ext4 image from it -- no root needed, since
`docker export` gives a tar and `mke2fs -d` populates through libext2fs. It boots
with a plain `/init` rather than systemd: the point is to prove Arch *userspace*
runs, and systemd would test systemd.

```
kvmu-arch: ======== ARCH LINUX USERSPACE ========
kvmu-arch: os      : Arch Linux
kvmu-arch: libc    : ld.so (GNU libc) stable release version 2.43.
kvmu-arch: bash    : 5.3.15(1)-release
kvmu-arch: coreutils: ls (GNU coreutils) 9.11
kvmu-arch: fork/pipe: /usr/bin has 946 entries
kvmu-arch: gzip    : kvmu
kvmu-arch: sha256  : 14cc5444a0c8c0d2
kvmu-arch: ======== DONE ========
```

The sha256 matches real KVM's byte for byte. A sweep by dynamic-dependency
count, which is the load the linker actually feels, is **identical under both**:

| binary | shared libs | kvmu |
|---|---|---|
| `gzip` | 3 | `gzip 1.14-modified` |
| `tar` | 4 | `tar (GNU tar) 1.35` |
| `openssl` | 11 | `OpenSSL 3.6.3` |
| `gpg` | 13 | `gpg (GnuPG) 2.4.9` |
| `curl` | 27 | `curl 8.21.0 ... libcurl/8.21.0 OpenSSL/3.6.3` |
| `pacman` | 42 | Pacman v7.1.0 - libalpm v16.0.1 |

411MB of unpacked distro, 946 binaries in `/usr/bin`, on a 2GB image with 1GB of
guest RAM.

#### One intermittent failure, unresolved

On the **first** kvmu run, `pacman` (42 shared libraries) died with:

```
Inconsistency detected by ld.so: dl-version.c: 204:
  _dl_check_map_versions: Assertion `needed != NULL' failed!
```

That is glibc's dynamic linker failing symbol-version resolution -- `needed` is
null when a `DT_NEEDED` entry is not in the link map. It has **not reproduced**
in the four kvmu boots since, and every other binary including `pacman` itself
has been correct. Ruled out on the way past: Arch ships no `glibc-hwcaps`
variants, so it is not kvmu's reduced CPUID steering `ld.so` to a different set
of libraries.

An intermittent linker failure under load is worse news than a deterministic one
-- it suggests a race rather than a missing feature, and the timer kick is the
obvious suspect. Recorded here rather than dismissed because a single sighting
of memory corruption is still a sighting.

#### A measurement bug worth remembering

The first Arch runs printed `Geeral Public Licese` and `Assertio ... eeded`, and
it was tempting to read that as UART character loss. It was not: `tr -d '\n'`
inside a shell heredoc deletes the *literal characters* `\` and `n`, so it ate
every letter n in the output. Check your own instrument before blaming the
thing being measured.

### glibc userspace works, not just musl

Everything up to here ran musl/busybox. A real distro rootfs -- Arch, Debian --
is **glibc**, which is a materially different exercise: a much larger dynamic
loader, heavier TLS use, and IFUNC resolvers that run before `main`. TLS is
exactly the path that was fragile (the FS base), so this was the largest untested
risk for a distro target.

`scripts/make-rootfs-glibc.sh` borrows the **host's** glibc rather than needing a
distro image or a network: it copies PIE binaries and every shared object `ldd`
names, at their original paths so the recorded interpreter and `DT_NEEDED`
entries resolve unchanged. It refuses any non-PIE binary, because the guest's
mmap floor would.

Under kvmu:

```
kvmu-glibc: ======== GLIBC USERSPACE ========
kvmu-glibc: loader: /lib64/ld-linux-x86-64.so.2
kvmu-glibc:   OK   cat: cat (GNU coreutils) 9.4
kvmu-glibc:   OK   id: id (GNU coreutils) 9.4
kvmu-glibc:   OK   ls: ls (GNU coreutils) 9.4
kvmu-glibc:   OK   uname: uname (GNU coreutils) 9.4
kvmu-glibc: glibc binaries: 4 ok, 0 failed
kvmu-glibc: ======== DONE ========
[    3.147504] reboot: System halted
```

Identical results under stock Firecracker with `/dev/kvm`, which is the baseline
that makes the kvmu run meaningful.

Two libcs coexist in the one image without trouble -- they are separate
processes -- so the musl `/init` drives the glibc binaries.

**Threads and `dlopen` too.** A purpose-built binary (`scripts/make-rootfs-glibc.sh`
will include any PIE you name) spawns four threads, each writing and re-checking
its own `__thread` slot across 200 malloc/free rounds with a `sched_yield()` in
the middle, then `dlopen`s a library:

```
                     real KVM                      kvmu
    gtest:  threads=4 tls_failures=0    threads=4 tls_failures=0
            dlopen=ok                   dlopen=ok
```

Per-thread TLS was the one to worry about -- every thread has its **own FS base**,
and the guest kernel reloads it on each context switch. It works because the
guest declines FSGSBASE and therefore switches FS with `wrmsr`, which kvmu
intercepts. This is the same fix that unblocked AMD, paying off twice.

Remaining untested in userspace: `AT_HWCAP2`-gated code paths, and anything
needing more than one vCPU.

### Port 0x80 was costing 534 exits a boot

Comparing the two runs turned up something the guest never complains about:

| | port 0x80 writes reaching the VMM |
|---|---|
| real KVM | **0** |
| kvmu (before) | **534** |

Port 0x80 is the POST/delay port. Nothing lives there -- Linux writes it from
`outb_p()` purely to burn an I/O cycle, which it does around every PIC and PIT
access. Real KVM absorbs it in-kernel so a VMM never sees one. kvmu was
surfacing every write, and Firecracker logged an error for each
(`IO write @ 0x80 failed: MissingAddressRange`) while the guest carried on
regardless.

Now absorbed in `legacy_io` alongside the PIT and PIC: 534 exits and 534 error
lines gone. The lesson is the one this file keeps repeating -- **diff kvmu
against real KVM rather than against expectations**; the guest was perfectly
happy and said nothing.

### Performance against real KVM — measured### Performance against real KVM — measured

`scripts/bench-kvm-vs-kvmu.sh`. Same `vmlinux`, same initramfs, both ways: the
paravirt patches are gated on kvmu's CPUID signature, so under real KVM the guest
takes the native path and never knows kvmu exists. Best of 3, host wall-clock to
`/init`'s DONE marker.

| | wall best | wall mean | host cpu | peak rss |
|---|---|---|---|---|
| stock Firecracker + `/dev/kvm` | 0.45 s | 0.66 s | 0.87 s | **62 MB** |
| kvmu | 0.79 s | 0.89 s | 0.96 s | **66 MB** |

**kvmu takes ~1.8x the wall time, and memory is at parity.**

It was **6.9x and 16x** before the two fixes below; the first measurement is kept
because what it pointed at was not what anyone would have guessed.

Note the guest's *own* printk timestamps say 0.62s vs 0.75s -- nearly equal --
and that is **not** a usable number: under kvmu the guest derives its timebase
differently and marks its TSC unstable mid-boot, so it under-reports its own
elapsed time. Measure from outside.

Where the time goes, counted over one boot:

| event | count |
|---|---|
| **shadow-MMU faults** | **207,763** |
| port-I/O exits (console: 2 per byte) | 38,408 |
| exception injections | 1,098 |
| ring 3 -> ring 0 transitions | 1,021 |
| CPUID | 405 |

Faults outnumber console exits 5:1, and at a few microseconds each for signal
delivery plus a page-table walk plus one `mmap` they account for essentially the
whole gap. The console is the obvious suspect and is **not** the problem.

**With a real disk in the path** (virtio-blk rootfs, read-only, timed directly):

| | best | runs |
|---|---|---|
| stock Firecracker + `/dev/kvm` | 0.31 s | 0.31 / 0.34 / 0.35 |
| kvmu | 0.73 s | 0.73 / 0.86 / 0.95 |

**2.4x**, against 1.8x for the initramfs boot -- the extra is virtio's exits,
which is the shape you would expect.

Three things about *measuring* this that cost time and are worth not repeating:

* **A read-write rootfs is corrupted by benchmarking it.** Killing the VMM
  mid-write leaves the ext4 journal dirty, so the first run of the next batch
  pays for a recovery and skews or fails. Benchmark a read-only image -- and note
  a dirty image cannot be mounted read-only *at all*, so rebuild it first.
* **`awk`'s `systime()` is a gawk extension.** The harness's deadline check
  silently never fired under mawk; it uses bash's `SECONDS` now.
* **The summary read stale files** from `/tmp` and cheerfully printed a ratio
  from a previous run. It clears them at startup now.

Also worth knowing about the bring-up image: `/tmp` is on the rootfs, not a
tmpfs, so `/init`'s filesystem-write step is skipped when the root is read-only.

The two fixes, both single-file, and their effect:

1. **A CR3 write flushes the entire shadow window.** `write_cr` calls
   `flush_all()`, which `PROT_NONE`s the whole 64TB reservation, so every
   address-space switch discards the *kernel* mappings too -- text, direct map,
   vmalloc, vmemmap -- and the guest re-faults on all of them. Linux shares those
   across every address space, and in the low-half layout they are disjoint from
   the user range, so only `[512GB, 16TB)` actually needs dropping. This is where
   the 200k faults come from.
2. **`adopt_region` copies the whole region.** It reads every page of the VMM's
   mapping and writes it into the memfd, materialising all of guest RAM at
   startup -- twice, since reading the anonymous source faults it in as well.
   That is the 1GB RSS. `mincore` says which pages are actually resident; the
   rest are zero and need not be touched.

**Result: faults fell from 207,763 to 17,993 (11.5x) and wall time from 4.73s to
0.79s (6.0x). RSS went from 1027MB to 66MB, against real KVM's 62MB.**

The CR3 change is the interesting one, and it is not a heuristic: Linux marks
kernel mappings *global* exactly so that real hardware does not flush them on a
CR3 write either. kvmu was being **more** aggressive than the CPU it emulates.
The low-half layout is what makes it checkable, since the user band
`[512GB, 16TB)` is contiguous and disjoint from kernel text below it and the
direct map, vmalloc and vmemmap above.

What remains of the 1.8x looked at this point like port I/O: ~36k exits, two per
console byte, since the boot log goes out through an 8250 one character at a
time, and doubled again because the command line asks for both `earlyprintk`
*and* `console=ttyS0`. It is the largest single slice by count. **But it was
never checked against time, and when it finally was, it did not hold up** -- see
"Where the remaining 1.8x actually goes" below for the instruction histogram and
the cost model that replaced this guess.

### Dead end: mapping a command-line virtio GSI through ACPI

The `acpi=off` requirement was attacked directly and **not solved**. Recorded so
the same road is not walked twice.

**The failure.** Firecracker declares virtio devices on the kernel command line
(`virtio_mmio.device=4K@0xc0001000:5`), which carries a bare GSI. Its MADT does
not set `ACPI_MADT_PCAT_COMPAT`, so a guest that parses ACPI concludes there is
no 8259, `nr_legacy_irqs()` is 0, and **no legacy IRQ descriptors are
preallocated** (`preallocated irqs: 0`). `request_irq()` then fails `-EINVAL`
inside `virtio_find_vqs()`, which logs nothing of its own -- the only symptom is
`probe of virtio0 failed with error -22`.

**What was tried.** Patch `vm_find_vqs()` to map the GSI through the interrupt
controller the way an ACPI-described device would:

```c
	if (!acpi_disabled) {
		int mapped = acpi_register_gsi(&vdev->dev, irq,
					       ACPI_EDGE_SENSITIVE, ACPI_ACTIVE_HIGH);
		if (mapped >= 0) irq = mapped;
		else dev_warn(...);
	}
```

At **probe** time deliberately, not when the parameter is parsed: builtin module
parameters go through `parse_args()` in `start_kernel()`, long before
`apic_intr_mode_init()` creates the I/O APIC's irqdomain.

**Result: no change.** Verified the patch was actually in the built image
(`strings vmlinux | grep "could not map GSI"` -> 1) and that `CONFIG_ACPI=y`, and
the warning never fired -- so `acpi_register_gsi()` *succeeded* and the probe
still failed `-22`. The mapping is therefore not what is missing, and the real
cause is somewhere further in. Reverted rather than leave code that does not work
and cannot be explained.

Two smaller things learned in the process:

* `virtio_mmio.c` already includes `<linux/acpi.h>`, and removing it breaks the
  build in a confusing way -- `of_property_read_bool` and `ACPI_PTR` both come in
  through it.
* `acpi_register_gsi()` is idempotent and returns an existing mapping, so an
  `irq_to_desc()` pre-check is unnecessary -- and `<linux/irqdesc.h>` cannot be
  included there anyway without `<linux/irq.h>` first.

**`acpi=off` therefore remains a requirement**, and it is a perfectly ordinary
Firecracker command line: the guest boots, mounts its rootfs, runs userspace and
halts cleanly with it. This is a wart, not a blocker.

### Where the remaining ~2x actually sits

> Superseded in part. The event counts below are sound, but the conclusion drawn
> from them -- that console I/O is what is left -- came from counting exits and
> never timing them. `KVMU_STATS=1` later showed exits are under half of all
> traps. Read "Where the remaining 1.8x actually goes" below for the current
> attribution.

After the CR3 and port-0x80 fixes, one virtio-blk rootfs boot costs:

| event | count |
|---|---|
| shadow-MMU faults | 17,672 |
| port I/O exits | ~30,000 (console: an LSR poll + a TX write per byte) |
| injections / ring 3 -> 0 | ~1,100 each |
| MMIO exits | 197 |

Faults and console I/O are now the same order, where faults used to outnumber
everything 5:1. The important part: **real KVM pays the same console exit count**
-- Firecracker emulates the 8250 in userspace either way, so those exits are not
kvmu's to remove. What differs is the cost *per* exit: a KVM vmexit against a
signal delivery plus decode plus emulate plus `sigreturn`.

So the remaining gap is per-exit overhead, and the levers are (a) fewer guest
exits, which mostly means less console output in production, and (b) a cheaper
trap path. Neither is a correctness issue and both want a quiet machine to
measure properly -- the numbers here move ±30% with host load, and real KVM's own
best time varied 0.41-0.98s across runs today.

**Two measurement traps**, both of which produced confident nonsense before being
caught:

* **`quiet` suppresses `/dev/kmsg`.** The bring-up `/init` logs through it, so
  the DONE marker vanishes and a benchmark polls until its deadline -- which
  looks exactly like a hang. Use a marker printed at emergency level
  (`reboot: System halted`) if measuring a quiet boot.
* **`/init` sleeps 2s before `poweroff`** so printk can drain. That dominates a
  quiet boot and makes the comparison meaningless without subtracting it.

### What is left (beyond DoD)

None of this is required for the Definition of Done, which boots from an
initramfs with no drives.

1. ~~**virtio-net**~~ — **working.** It was blocked on the environment, not the
   code, and the code turned out to be right first try once a TAP existed:

   ```
   kvmu-net:   eth0  62:1c:92:9c:96:75
   kvmu-net:   OK: 3 packets transmitted, 3 packets received, 0% packet loss
   kvmu-net:   round-trip min/avg/max = 0.515/9.744/27.970 ms
   kvmu-net:   172.30.0.1  0x1  0x2  ca:b2:bd:8e:e8:1c  *  eth0
   kvmu-net:   TCP send OK
   kvmu-net:   rx_packets=26 tx_packets=14
   ```

   The host received `hello-from-kvmu-guest` on a listening socket, so this is
   bidirectional streaming, not just ICMP: both virtqueues and the interrupt
   path work. Reproduce with `scripts/make-initramfs-net.sh` and
   `$KVMU_DIR/fc-net.json`, after:

   ```
   sudo ip tuntap add dev kvmu0 mode tap user $USER
   sudo ip addr add 172.30.0.1/24 dev kvmu0 && sudo ip link set kvmu0 up
   ```

   The average RTT is high (9.7ms, against ~0.1ms on real KVM) but the *minimum*
   is 0.5ms, so this is first-packet cost -- ARP, shadow fills, and the driver's
   first interrupts -- rather than steady-state throughput. Measuring that
   properly is a follow-up.
2. **`acpi=off`** is still required for command-line virtio devices. Mapping the
   GSI via `acpi_register_gsi()` at probe time was tried and does **not** fix it
   (see the dead end above) -- the mapping succeeds and the probe still fails, so
   the cause is elsewhere. The other route is Firecracker describing the device
   in the DSDT rather than on the command line.
3. **SMP** — one vCPU only. IPIs and x2APIC are not implemented.
4. **PKU isolation** — **working against unmodified Firecracker**, opt-in via
   `KVMU_ISOLATE=1`. Read/write only: the execute hole stays open.

   The hole, stated precisely: guest virtual addresses *are* host virtual
   addresses (GVA == HVA is what makes the shadow MMU cheap), and the VMM lives
   in the same address space. A guest that simply **names** a VMM address reaches
   it -- no page-table entry, no shadow fill, no cooperation from kvmu. The CPU
   just does the load. `without_isolation_a_guest_can_read_vmm_memory` asserts
   exactly that, so the fix is demonstrably a fix rather than a claim.

   `crates/kvmu/src/pkey.rs` closes it. VMM pages are tagged with a protection
   key; `PKRU` denies that key for the duration of every guest run and re-opens
   it on every trap. `wrpkru` is ~20 cycles with no TLB flush, so the boundary is
   crossed on every entry and exit without the cost a page-table switch would
   carry. Tested: an isolated guest reading a tagged VMM page gets
   `Exit::Fault` naming the address it reached for, never the secret; and an
   isolated guest still demand-pages, traps and emulates normally.

   Three things made this work, each non-obvious:

   * **`PKRU` gates data, not instruction fetch.** That is what lets the VMM's
     own code be tagged and still execute while the key is closed -- otherwise
     the handler could not run at all to re-open it.
   * **The alternate signal stack must stay untagged**, because the trampoline
     pushes to it before it can execute `wrpkru`. The trampoline re-opens the key
     as its first act, for the same reason it restores the FS base there.
   * **`sigreturn` restores `PKRU`** from the signal frame, so resuming a guest
     re-closes the key with no work from us. Only the exit path has to re-open
     it explicitly.

   **The "multithreaded VMM makes this impossible" conclusion was wrong.** It
   was recorded here for a while, on this reasoning: a fresh thread reports
   `PKRU = 0x55555554` -- every non-zero key access-disabled -- and `pkey_alloc`
   clears the bits only for the *calling* thread, so tagging makes every other
   thread fault on its own stack. That much is true, and arming it did kill the
   `kvmu-tick` thread on the trampoline's first instruction.

   What it missed is that **`PKRU` is inherited across `pthread_create`**.
   `scripts/probe-pkru-inherit.c` measures it directly:

   ```
   main at start    PKRU = 0x55555554
     child thread   PKRU = 0x55555554  (created BEFORE pkey_alloc)
   pkey_alloc -> 1
   main after alloc PKRU = 0x55555550
     child thread   PKRU = 0x55555550  (created AFTER pkey_alloc)
     child thread   PKRU = 0x00000000, tagged page reads 42
   ```

   So the requirement is not "be single-threaded when tagging", which is
   impossible by then -- it is "**allocate the key while single-threaded**", and
   every thread the VMM later spawns inherits it open. Firecracker still has one
   thread when it first touches KVM, so `Kvm::new()` is that moment;
   `pkey::arm_early()` allocates there and tags nothing. The invariant travels
   on the key itself (`alloc_single_threaded`) rather than being re-derived at
   tagging time, when the answer has already changed. `pkey.rs` has a test.

   Four things must stay untagged, and only the first was known:

   * **every alternate signal stack in the process**, not just the arming
     thread's -- the trampoline pushes to it before it can reach `wrpkru`, and
     `sigaltstack` is per-thread while `pkey_mprotect` is process-wide;
   * the **host stack the vCPU runs on**, because `Vcpu::run` parks a `ucontext`
     there and every VM exit returns through `setcontext`, so tagging it breaks
     the *exit* path;
   * **guest RAM as the VMM maps it** -- `keep_open` covered the shadow window
     and the arena, the addresses the *guest* names, but Firecracker maps the
     same memfd into its own heap area to build boot params and drive virtio,
     and tagging that locks the guest out of its own memory. Now skipped by
     backing file (`kvmu-guest-ram`), so it stays right wherever the regions
     land;
   * the **Syscall User Dispatch selector**, which is the one that is easy to
     miss because *the kernel* is what touches it. SUD makes the kernel read
     that byte on every syscall, and kernel access to user memory honours PKRU.
     Tagged, the first syscall dies in `do_syscall_user_dispatch` via
     `force_fatal_sig` -- surfacing as SIGSEGV with `si_code = SI_KERNEL` and
     `si_addr = 0`, which is a **#GP's** signature, not a protection key's, and
     sends you hunting a privileged instruction that does not exist. It is
     punched back to key 0 after tagging, so only that page reopens rather than
     the whole segment it sits in.

   With those three fixed, tagging completes (39 mappings) and **the guest boots
   under a fully tagged VMM**: with `KVMU_ISOLATE=1 KVMU_ISOLATE_TAGONLY=1`,
   which tags everything but never closes the key, the kernel gets as far as
   `Dynamic Preempt: none`. That knob exists precisely to separate "tagging
   broke something" from "running denied broke something", which are otherwise
   indistinguishable from outside.

   **This now works end to end.** With `KVMU_ISOLATE=1`, against unmodified
   Firecracker:

   ```
   kvmu: PKU isolation armed, 33 mappings tagged
   [    0.517774] Run /init as init process
   [    2.851080] reboot: System halted
   ```

   33 VMM mappings carry the key, `PKRU` denies it for the whole of every guest
   run (`denied=0x4`), and the guest boots to init and halts cleanly. Verified
   by `smaps`: the `Vcpu` on the heap reports `ProtectionKey: 1` while the
   shadow window, arena, alternate stack and SUD selector all report `0`.

   Two bugs stood between the tagging working and the *running* working, and
   both are worth keeping because neither presents anywhere near its cause.

   **1. The failure was in tagging, not in denying.** `KVMU_ISOLATE_TAGONLY=1`
   tags everything but never closes the key; it failed identically, while the
   unisolated baseline booted with zero `DECLINED`. That split the variables.
   Bisecting with `KVMU_ISOLATE_LIMIT` / `KVMU_ISOLATE_SKIP` then showed a
   *single* 2MB anonymous mapping was fatal -- skip it and everything else could
   be tagged. It was a **thread stack**, and the reason follows from
   `scripts/probe-pku-signal.c`: the kernel cannot deliver a signal whose frame
   lands on tagged memory. Our handler is process-wide, so any VMM thread can
   take one, and a thread with no alternate stack gets its frame on the stack it
   is standing on. Threads are now found via `/proc/<tid>/syscall` (whose
   second-to-last field is the thread's SP -- `startstack` in `stat` is not
   meaningful for pthreads) and their stacks skipped by name:

   ```
   kvmu: tag[-] ... SKIPPED, stack of 526052/kvmu-irqfd
   kvmu: tag[-] ... SKIPPED, stack of 526051/kvmu-tick
   kvmu: tag[-] ... SKIPPED, stack of 526050/fc_vcpu 0
   kvmu: tag[-] ... SKIPPED, stack of 526043/firecracker-kvm
   ```

   Note where this surfaced: a fault at the *first instruction* of
   `kvmu_signal_trampoline` on the **vCPU** thread, with a perfectly valid RSP,
   caused by a mapping belonging to a different thread entirely.

   **2. `sigreturn` reinstalls the denied `PKRU`.** With tagging fixed, the boot
   died with `si_code = 4` (`SEGV_PKUERR` -- a real key violation this time) in
   `exit_trampoline`, on `call *GOT[setcontext]`, faulting at exactly its own GOT
   slot. The cause: `sigreturn` restores the `PKRU` saved when the signal was
   taken, which is the **denied** value because the guest was running. The
   `wrpkru` in the signal trampoline only covers the handler itself, so
   everything after `sigreturn` on the exit path ran with the key shut, and the
   first VMM memory `exit_trampoline` touches is its own GOT.

   The fix is `kvmu_exit_trampoline_pku`, a four-instruction shim that opens the
   key and jumps to `exit_trampoline`. `exit_to_host` selects it only when
   isolation is armed -- decided *there*, where the answer is already known,
   because a branch inside the shim would have to read VMM memory to know which
   way to go. `wrpkru` clobbers only eax/ecx/edx, so the `vcpu` argument in RDI
   survives.

   What this does and does not claim: the guest can no longer **read or write**
   kvmu's or Firecracker's memory. It can still *execute* their code, because
   PKU has no execute bit. And tagging walks `/proc/self/maps` once, so memory
   the VMM maps *after* arming stays reachable -- neither is closed here.

   The remaining route, for the execute hole and for late mappings alike, is to
   **keep the guest in its own address space** -- the only thing that closes
   both, since PKU has no execute bit and no view of mappings made later.
5. **Performance** — **1.8x** real KVM on wall time (1.07s vs 0.58s, best of
   five), memory at parity (65MB both), after fixing the CR3 over-flush and the
   guest-RAM copy. Attributed below; an earlier note here blamed port I/O, and
   that was **measured to be wrong**.

Reproduce with `scripts/fc-build-patched.sh`. Note the two host prerequisites it
documents: the build deps (`libclang-dev`, `cmake`, `libseccomp-dev`) and
`sudo sysctl -w vm.mmap_min_addr=4096`.

---

### Where the remaining 1.8x actually goes

`KVMU_STATS=1` makes the vCPU dump exit counts by kind, a port histogram, an
emulated-instruction histogram, and TSC-timed handler seconds at the first
`Hlt`. A full Firecracker boot to `reboot: System halted`:

```
kvmu stats: exits=70898 emulated=129825 fills=15982 exc=988 irq=65
kvmu time:  153052 traps, 0.277s in handler (1.81 us/trap)
  insn out               35457      insn swapgs            13256
  insn in                35439      insn sysret             5449
  insn ac_flag           19057      insn cli                 556
  insn mov_to_cr3        18196      insn cpuid               403
```

So ~153k traps against a ~0.5s gap: **0.28s is inside our handler, and the
remainder is the kernel's signal delivery and `sigreturn`** -- ~135k signals at
the 1-2us a Linux signal round trip costs is 0.15-0.30s, which closes the budget
without anything unaccounted for. The whole overhead is therefore

```
    gap  ~=  trap_count  x  ~4us
```

and **trap count is the only variable worth attacking**. No individual
instruction's emulation is slow; there are simply a lot of traps.

**Wall clock cannot resolve any single one of these -- do not try.** Run-to-run
spread on this host is ±20%, about ±0.2s, and the model above says removing
*half* the console traps should save ~0.14s. Measured, both configs, and the
numbers say exactly that nothing is resolvable:

| | exits | traps | handler | wall (best) |
|---|---|---|---|---|
| `fc-pvirq.json` | 70,898 | 153,052 | 0.277s | 1.07s |
| `fc-noearly.json` | 35,945 | 120,254 | 0.352s | 1.04s |

A 49% cut in exits moved wall time 3% and moved *handler* time up. That is not
evidence the console is free -- it is evidence the experiment was underpowered.
The earlier note in this file blamed port I/O for the remaining gap; port I/O is
indeed the largest slice **by count**, but that claim had never been checked
against time, and it cannot be checked this way. Compare trap counts and handler
microseconds, which are stable, and reserve wall clock for changes big enough to
clear 0.2s.

What the histogram does show, and the old note never mentioned, is three trap
sources that are pure overhead:

* **`stac`/`clac` — 19,057.** Every `copy_{to,from}_user` brackets itself with
  two SMAP flag toggles. At CPL 3 both are privileged, so each one is a full
  signal round trip to flip one virtual RFLAGS bit.
* **`mov %reg,%cr3` — 18,196.** Context switches. Each also invalidates the
  shadow, and the refills are most of the 15,982 `fills` (an `mmap` apiece).
* **`swapgs` — 13,256.** Twice per kernel entry/exit.

**`stac`/`clac` are now gone -- fixed.** Not by emulating them better and not by
patching the guest: by **not advertising SMAP in CPUID leaf 7**. Linux emits
`stac` through `alternative("", __ASM_STAC, X86_FEATURE_SMAP)`, so a guest that
sees no SMAP has every one of them patched to a NOP during early boot. One line
in `default_cpuid()`, stock kernel machinery doing the work -- which is the
guiding principle applied to performance rather than to correctness.

```
  before   153,052 traps   129,825 emulated   ac_flag 19,057
  after    135,836 traps   112,073 emulated   ac_flag      0     (-11%)
```

Wall time did not visibly move, exactly as the model predicts (0.055s against a
0.2s noise floor). Trap count is the measurement that showed it worked. The
guest loses SMAP hardening, which is a real if minor cost, and loses nothing
kvmu was providing: `Shadow` enforces SMAP only when the guest sets `CR4.SMAP`,
which it now never does, so the walker and the guest still agree.

Left, in value order:

* **CR3, 18,196.** The biggest remaining non-console block and the most valuable,
  because the trap is semantically necessary but the flush-and-refault behind it
  is not: it also drives most of the 16k `fills`, one `mmap` apiece.
* **`swapgs`, 13,256.** Paravirtualisable the same way `cli`/`sti`/`popfq`
  already are in `pvirq.py` -- which is why `cli` is 556 and not 50,000.
* **Console, 71k.** Largest by count, and the only one that needs no cleverness
  at all: batch the LSR poll, or stop the guest asking for two consoles.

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

* **Linux's default `PKRU` is `0x55555554` -- every non-zero key denied** -- and
  it is inherited by new threads. `pkey_alloc(flags, 0)` opens the key for the
  *calling thread only*. Any scheme that tags memory the whole process needs
  must first open the key on every thread, including ones it did not create.
* **The guest register file lives in VMM memory.** Closing a protection key in
  Rust before calling `kvmu_guest_enter` therefore makes the entry asm unable to
  read the registers it is about to load. The key has to be closed *inside* the
  entry sequence, after everything has been staged onto the guest stack -- which
  is why that asm now pushes RIP/RDI/RAX/RCX/RDX/RSI before `wrpkru` and pops
  them after.

* **A protection-key violation has its own `si_code`: `SEGV_PKUERR` (4)**, not
  `SEGV_ACCERR`. A handler that only recognises `MAPERR`/`ACCERR` lets a PKU
  denial fall through to the instruction decoder, which then reports a perfectly
  ordinary `mov` as an unknown instruction -- the failure looks like a decoder
  gap rather than the protection check doing its job.
* **A memory fault the shadow MMU declines is the guest reaching outside its own
  address space**, i.e. at the VMM. That is now reported as `Exit::Fault` naming
  the address, rather than falling through to the privileged-instruction path.
  Privileged instructions never arrive that way: they raise #GP, whose `si_code`
  is `SI_KERNEL`.
* **`pkey_mprotect` is process-wide, `PKRU` is per-thread.** Tagging from one
  thread tags every other thread's memory too -- which under `cargo test` means
  one test arming isolation breaks its concurrent neighbours. Tests tag a single
  page and rely on the per-thread key close instead.

* **`KVMU_DEBUG=` (empty) used to count as *on*.** `var_os().is_some()` is true
  for an empty value, and shell wrappers routinely write
  `KVMU_DEBUG="${KVMU_DEBUG:-}"`. The trace then interleaves with the guest's
  own serial output, character by character, and a perfectly good boot looks
  like garbage. `debug_enabled()` now requires a non-empty value.
* **Only one guest kernel image should exist.** The engine and the guest kernel
  evolve together -- `kernel/pvirq.py` is a *guest* patch -- so a stale image
  against a current engine panics in `start_kernel` with a direct-map CR2, which
  looks exactly like an engine regression and is not one. `$KVMU_DIR` used to
  accumulate images; it now holds only `vmlinux-pvirq`, every `fc-*.json` names
  it, and `fc-build-patched.sh` **refuses to boot an image older than anything
  in `kernel/`**.
* **`sysctl -w vm.mmap_min_addr=4096` does not survive a reboot**, and without
  it `Shadow::reserve` fails with `EPERM` for any low window. That used to
  surface as `Firecracker panicked ... VcpuFd(Error(1))`, which is close to
  undiagnosable. `Shadow::reserve` now recognises the case and names the sysctl,
  and `fc-build-patched.sh` checks the floor before it builds anything. Unit
  tests no longer depend on it at all -- they read the live floor.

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
* **Check the guest source before "fixing" a value that looks wrong.**
  `TSS.RSP0` reading back equal to the TSS base looked like an obvious bug; it is
  exactly what `cpu_init()` programs, because the entry stack sits directly below
  the TSS. Half an hour of reading beat a plausible repair.
* **What you push on an exception frame is what the guest reasons about.** The
  guest decides whether to `swapgs` from the CS *we* supply. A stale kernel CS on
  a ring-3 fault made Linux skip the swap and fault forever on its first per-CPU
  access -- a corruption with no wrong memory anywhere.
* **A guest flag put into the *real* EFLAGS applies to kvmu too.** Setting
  `RFLAGS.AC` for real enabled x86 alignment checking for the signal handler as
  well as the guest, and killed the process on the handler's own misaligned
  stores. IF, AC and IOPL are all virtual; keep them out of the CPU.
* **Not every privilege transition traps.** `iretq` to a CS with RPL 3 is a
  *same-privilege* return when the host CPL is already 3, so the guest enters
  its own userspace natively and invisibly. Kernel-to-kernel `iret` traps only
  because returning to RPL 0 is illegal at CPL 3. Assume nothing about what
  faults -- check the direction of the privilege change.
* **Diagnostics run in the signal handler too.** `std::env::var_os` on the fault
  path allocates and locks, and killed the process from inside the handler. Any
  flag read there must be a plain atomic published from host context, with no
  lazy initialisation -- caching alone is not enough.
* **UMIP silently steals five instructions.** On a host with UMIP, `sgdt`,
  `sidt`, `sldt`, `str` and `smsw` are emulated by the *host kernel* and return
  *host* values; no signal reaches kvmu, so no decoder arm can help. They have to
  be removed from the guest.
* **An exit the VMM merely does not handle is as fatal as a wrong one.**
  Firecracker aborts on any `VcpuExit` variant its match does not name, so an
  idle vCPU must return `EAGAIN` rather than any exit at all. When adding a
  facade behaviour, check the VMM's *match arms*, not just that the value is
  plausible.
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
