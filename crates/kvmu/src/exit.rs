//! vCPU exit reasons, shaped to match `kvm_run`'s exit taxonomy.
//!
//! The variants and their semantics deliberately mirror `KVM_EXIT_*` so that a
//! VMM written against `kvm-ioctls` sees the same state machine it already
//! handles. In particular `Io { .. }` follows KVM's completion protocol: on an
//! `In`, the VMM writes the value back and the next `run()` applies it to RAX.

/// Direction of a port-I/O exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoDir {
    In,
    Out,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// `KVM_EXIT_IO`
    Io {
        dir: IoDir,
        port: u16,
        size: u8,
        /// For `Out`, the value the guest wrote. For `In`, undefined on exit;
        /// the VMM fills it in via [`crate::vcpu::Vcpu::complete_io_in`].
        value: u32,
    },
    /// `KVM_EXIT_MMIO`
    Mmio {
        gpa: u64,
        size: u8,
        write: bool,
        value: u64,
    },
    /// `KVM_EXIT_HLT`. Real KVM parks the vCPU internally until an interrupt
    /// arrives; we surface it so a driver can decide.
    Hlt,
    /// `KVM_EXIT_SHUTDOWN` (triple fault) or a guest-requested reset.
    Shutdown,
    /// The guest took a fault we could not attribute to a privileged
    /// instruction. Carries the faulting address and RIP for diagnosis.
    Fault { addr: u64, rip: u64 },
    /// The guest's own page tables refuse this access, so a real CPU would
    /// vector #PF through the guest IDT with CR2 set. Surfaced here until
    /// exception injection exists; `error_code` is the value hardware would
    /// push on the guest stack.
    PageFault { gva: u64, error_code: u32 },
    /// Guest executed an instruction we do not yet decode. This is the honest
    /// "not implemented" signal rather than silently corrupting guest state.
    UnknownInstruction { rip: u64, bytes: [u8; 16] },
    /// Guest-userspace `syscall` intercepted via Syscall User Dispatch.
    Syscall { nr: u64 },
    /// `KVM_EXIT_INTR`: the run loop was interrupted by a host signal.
    Interrupted,
}

impl Exit {
    /// Whether this exit means the vCPU cannot continue without VMM action
    /// beyond the ordinary I/O completion protocol.
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Exit::Shutdown
                | Exit::Fault { .. }
                | Exit::UnknownInstruction { .. }
                | Exit::PageFault { .. }
        )
    }
}
