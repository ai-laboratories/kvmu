//! `kvmu` -- a `/dev/kvm`-shaped hypervisor that needs no `/dev/kvm`.
//!
//! The goal is to run Firecracker inside an ordinary cloud VM that has neither
//! bare-metal access nor nested virtualisation. Rather than emulating an x86 CPU
//! in software, `kvmu` executes guest instructions **on the real CPU in ring 3**
//! and intercepts only what the hardware refuses to run there, using stock
//! unprivileged Linux facilities:
//!
//! * privileged instructions trap as `SIGSEGV` (#GP at CPL 3)
//! * `cpuid` traps via Intel CPUID faulting (`arch_prctl(ARCH_SET_CPUID, 0)`)
//! * guest-userspace `syscall` traps via Syscall User Dispatch
//! * guest paging is shadowed onto host paging with `mmap`
//!
//! See `DESIGN.md` for the architecture and the measured basis for each choice.

pub mod decode;
pub mod exit;
pub mod ioapic;
pub mod kvm;
pub mod lapic;
pub mod mem;
pub mod mmu;
pub mod pic;
pub mod pkey;
pub mod pit;
pub mod vcpu;

pub use exit::{Exit, IoDir};
pub use ioapic::IoApic;
pub use kvm::{Kvm, MemoryRegion, VcpuExit, VcpuFd, VmFd, VmLayout};
pub use lapic::Lapic;
pub use pic::Pic;
pub use pkey::GuestIsolation;
pub use pit::Pit;
pub use mem::{GuestMemory, MemSlot};
pub use mmu::{Access, Shadow, Walk, WalkError};
pub use vcpu::{Arena, CpuidEntry, IrqLine, Regs, Sregs, Vcpu};
