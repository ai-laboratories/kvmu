# kvmu — project context

## Read this first

**[PROGRESS.md](PROGRESS.md) is the living log.** It holds what works, proven
dead ends, exactly where we are stuck, and the next step. Read it before doing
anything, and **update it as work happens** — it is how a new session resumes
without re-deriving everything.

[DESIGN.md](DESIGN.md) holds the architecture and the measured evidence behind
each decision.

## What we're building

Run a **fully booted Firecracker microVM** inside an ordinary cloud VM with **no
nested virtualisation and therefore no `/dev/kvm`**. That is the Definition of
Done — not a sandbox, not an emulator: a real Firecracker microVM.

The approach is **direct execution**, not emulation: guest instructions run on
the real CPU in ring 3, and we intercept only what the hardware refuses to run
there (privileged instructions → `SIGSEGV`, `cpuid` → CPUID faulting, guest
syscalls → Syscall User Dispatch). Everything else runs at native speed.

**Guiding principle from the user:** use as much of the underlying machine as the
hardware allows; emulate only the irreducible remainder. Prefer the real CPU,
real page tables, and stock kernel facilities over anything written in software.

## Constraints that are not negotiable

* Unprivileged userspace inside a VM. **No `/dev/kvm`, no nested virt, no kernel
  module, no bare metal.**
* Must work inside a container (verified: Docker, default seccomp, no
  `--privileged`).
* Firecracker itself stays unmodified (recompiling it against a compatible crate
  is acceptable; patching its source is not).

## Working style that fits this project

* **Measure, don't assume.** Several attractive ideas died on contact with
  hardware (see the dead-ends table in PROGRESS.md). Write a probe first.
* **Keep a known-good reference.** The baseline kernel boots; every failure since
  is attributable to our changes. Preserve that property.
* Report honestly. If it doesn't boot, say so and say where it died.

## Repo map

```
crates/kvm-ioctls-kvmu/    kvm-ioctls-shaped facade; Cargo [patch] target
crates/kvmu/src/
  vcpu.rs     direct-execution vCPU: guest entry, trap-and-emulate, VM exits
  decode.rs   decoder for the *trapping* subset of x86-64 (not the whole ISA)
  mem.rs      guest physical memory, GPA -> host pointer, guest atomics
  mmu.rs      shadow MMU: guest page-table walker + mmap-based shadowing
  lapic.rs    in-kernel local APIC: register page, timer, EOI
  pit.rs      in-kernel 8254 timer (counters derived from real host time)
  pic.rs      in-kernel 8259 PIC pair
  ioapic.rs   in-kernel I/O APIC: GSI -> vector routing
  pkey.rs     PKU isolation: VMM memory behind a protection key
  kvm.rs      KVM object model: Kvm/VmFd/VcpuFd/VcpuExit, guest-RAM adoption
  exit.rs     exit reasons, shaped to match kvm_run
kernel/
  lowhalf.sh          relocate Linux's x86-64 memory layout below 2^47
  lowhalf-head64.py   fix early-boot "kernel owns the top PGD slot" assumptions
  lowhalf.config      kernel config fragment for a kvmu guest
  Dockerfile          kernel build toolchain (host lacks bison/flex/libelf)
scripts/
  make-test-vm.sh     KVM VM with nested virt OFF -> the target environment
  probe-primitives.c  the four interception mechanisms
  probe-segrebase.c   the segment-base dead end
  kvmboot.c           Firecracker-compatible KVM loader with single-step tracing
  fc-tryboot.sh       boot a vmlinux under Firecracker, dump serial
  fc-tryboot-initrd.sh  boot all the way to PID 1 with an initramfs
  make-initramfs.sh   PIE (Alpine) initramfs for validating guest userspace
  fc-build-patched.sh build unmodified Firecracker against kvmu, then boot it
```

Kernel sources and built images live **outside the repo** in `$KVMU_DIR`
(default `~/.cache/kvmu-kernel`, hundreds of MB). Do not commit them, and do
**not** put them in `/tmp` — a reboot wiped them once already. Everything there
is reproducible from `kernel/` against a pristine `linux-6.1` tarball.

## Commands

```bash
cargo test --release                  # 139 tests, incl. real guest execution
cargo run --release --bin kvmu-demo   # native execution demo
docker build -t kvmu-kbuild kernel/   # kernel build toolchain
```
