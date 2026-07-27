# kvmu

Running Firecracker inside a cloud VM that has **no `/dev/kvm` and no nested
virtualisation** — by executing guest code directly on the real CPU in ring 3
and intercepting only what the hardware refuses to run there.

**Status: work in progress.** The CPU execution core works and is validated in
the target environment. The shadow MMU, interrupt controllers, and KVM ioctl
surface needed to boot a real Linux kernel are designed but not built. See
[DESIGN.md](DESIGN.md) for the full architecture, measurements, and an honest
roadmap.

## The idea in one table

| Guest action | Host mechanism | Cost |
|---|---|---|
| `hlt`, `in`/`out`, `mov %cr*`, `rd/wrmsr`, `cli`, `swapgs`, … | #GP at CPL 3 → `SIGSEGV` | trap + emulate |
| `cpuid` | Intel CPUID faulting | trap + emulate |
| guest-userspace `syscall` | Syscall User Dispatch → `SIGSYS` | trap + emulate |
| **everything else** | **runs natively on the CPU** | **zero** |

All of these work from unprivileged userspace with no kernel module — measured on
bare metal *and* inside a non-nested VM.

## Try it

```bash
cargo test --release                      # 20 tests, incl. real guest execution
cargo run --release --bin kvmu-demo       # run a guest program natively
```

Sample output — 800M guest instructions executed, 8 emulated:

```
  exit 1: IO_OUT  port 0x3f8 <- 0x00
  exit 3: IO_OUT  port 0x3f8 <- 0x47 'G'      <- from our synthetic CPUID
  exit 4: IO_IN   port 0x3f8 -> 0x4b 'K'
  exit 5: IO_OUT  port 0x3f8 <- 0x4b 'K'      <- VMM-supplied value round-tripped
  exit 6: HLT

guest instructions run  : ~800000000 (natively, on the real CPU)
instructions emulated   : 8
effective rate          : 13.41 G guest-insn/s
```

## Reproduce the target environment

```bash
scripts/make-test-vm.sh          # KVM VM with nested virt disabled -> no /dev/kvm
scripts/probe-primitives.c       # verifies the four interception mechanisms
scripts/fc-boot.sh               # drives a Firecracker boot (fails without kvmu)
```

Inside that VM, Firecracker configures successfully and dies at exactly one
point, which is the gap this project exists to close:

```
Start microvm error: Kvm error: Error creating KVM object:
No such file or directory (os error 2)
```

## The guest kernel

kvmu runs guest kernel code natively in host ring 3, but host userspace cannot
map above 2^47 — and stock Linux puts its code *and* its pointers at
`0xffff8880…`. Rather than binary-translate every memory operand, we relocate
the guest kernel into the low half so it runs natively with no translation.

```bash
kernel/lowhalf.sh    <linux-src>   # relocate the memory layout, switch code model
kernel/lowhalf.config              # config fragment (KASLR off, no modules, ...)
```

| region | stock | kvmu |
|---|---|---|
| kernel text | `0xffffffff80000000` | `0x40000000` (1GB) |
| direct map | `0xffff888000000000` | `0x100000000000` (16TB) |
| vmalloc | `0xffffc90000000000` | `0x200000000000` (32TB) |
| vmemmap | `0xffffea0000000000` | `0x300000000000` (48TB) |

Keeping kernel text under 2GB is what allows `-mcmodel=kernel` (which assumes
text in the *top* 2GB) to become `-mcmodel=small`. Guest userspace is pushed
above 2GB by `mmap_min_addr`, which makes guest images **PIE-only**.

## Layout

```
crates/kvmu/src/
  vcpu.rs     direct-execution vCPU: guest entry, trap-and-emulate, VM exits
  decode.rs   decoder for the *trapping* subset of x86-64 (not the whole ISA)
  mem.rs      guest physical memory, GPA -> host pointer, guest atomics
  exit.rs     exit reasons, shaped to match kvm_run
kernel/
  lowhalf.sh      relocate Linux's x86-64 memory layout below 2^47
  lowhalf.config  kernel config fragment for a kvmu guest
```
