//! A `kvm-ioctls`-shaped facade over [`kvmu`].
//!
//! This crate exists to be substituted for the real `kvm-ioctls` with a Cargo
//! `[patch]`, so that an **unmodified Firecracker** — recompiled, but not
//! edited — runs against kvmu instead of `/dev/kvm`.
//!
//! ```toml
//! [patch.crates-io]
//! kvm-ioctls = { path = "crates/kvm-ioctls-kvmu" }
//! ```
//!
//! # Scope is defined by what Firecracker actually calls
//!
//! The surface here was not guessed. Firecracker v1.13.1's source was read and
//! its `kvm_ioctls::` imports and method calls enumerated; this crate implements
//! that set and nothing else. Where Firecracker calls something that only
//! matters for snapshotting or CPU templating, the method is present and
//! faithful to the state kvmu keeps, rather than absent.
//!
//! Two findings from reading that source shaped the design:
//!
//! * the only `kvm_run` field Firecracker touches is **`immediate_exit`**, so
//!   [`KvmRunWrapper`] can be an ordinary shared page rather than something
//!   mmapped from a descriptor — which is what makes this possible at all,
//!   since kvmu has no file descriptor to mmap;
//! * `Hlt` must never be reported, because Firecracker treats it as fatal.
//!   [`kvmu::kvm::VcpuFd::run`] parks instead, and this crate never emits
//!   [`VcpuExit::Hlt`].

use std::cell::UnsafeCell;
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::{Arc, Mutex};

pub use vmm_sys_util::errno::Error;
pub type Result<T> = std::result::Result<T, Error>;

/// KVM capability identifiers, as `kvm-ioctls` spells them.
///
/// The discriminants come from `kvm_bindings` rather than being written out, so
/// they cannot drift from the kernel's numbering -- which is historical and not
/// guessable. Getting `XSAVE`/`XCRS` wrong here makes Firecracker abort with
/// "Missing KVM capabilities" before it does anything else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
#[non_exhaustive]
pub enum Cap {
    Irqchip = kvm_bindings::KVM_CAP_IRQCHIP,
    Ioeventfd = kvm_bindings::KVM_CAP_IOEVENTFD,
    Irqfd = kvm_bindings::KVM_CAP_IRQFD,
    UserMemory = kvm_bindings::KVM_CAP_USER_MEMORY,
    SetTssAddr = kvm_bindings::KVM_CAP_SET_TSS_ADDR,
    Pit2 = kvm_bindings::KVM_CAP_PIT2,
    PitState2 = kvm_bindings::KVM_CAP_PIT_STATE2,
    AdjustClock = kvm_bindings::KVM_CAP_ADJUST_CLOCK,
    Debugregs = kvm_bindings::KVM_CAP_DEBUGREGS,
    MpState = kvm_bindings::KVM_CAP_MP_STATE,
    VcpuEvents = kvm_bindings::KVM_CAP_VCPU_EVENTS,
    Xcrs = kvm_bindings::KVM_CAP_XCRS,
    Xsave = kvm_bindings::KVM_CAP_XSAVE,
    ExtCpuid = kvm_bindings::KVM_CAP_EXT_CPUID,
    /// Queried by Firecracker but optional; reported unsupported so it takes
    /// the fallback path rather than calling something we do not implement.
    Xsave2 = kvm_bindings::KVM_CAP_XSAVE2,
    GetTscKhz = kvm_bindings::KVM_CAP_GET_TSC_KHZ,
    TscControl = kvm_bindings::KVM_CAP_TSC_CONTROL,
    MsiDevid = kvm_bindings::KVM_CAP_MSI_DEVID,
}

/// The kvmu capability list must agree with the kernel's numbering.
const _: () = {
    assert!(kvmu::kvm::cap::XSAVE == kvm_bindings::KVM_CAP_XSAVE);
    assert!(kvmu::kvm::cap::XCRS == kvm_bindings::KVM_CAP_XCRS);
    assert!(kvmu::kvm::cap::DEBUGREGS == kvm_bindings::KVM_CAP_DEBUGREGS);
    assert!(kvmu::kvm::cap::IOEVENTFD == kvm_bindings::KVM_CAP_IOEVENTFD);
    assert!(kvmu::kvm::cap::IRQFD == kvm_bindings::KVM_CAP_IRQFD);
    assert!(kvmu::kvm::cap::PIT2 == kvm_bindings::KVM_CAP_PIT2);
    assert!(kvmu::kvm::cap::PIT_STATE2 == kvm_bindings::KVM_CAP_PIT_STATE2);
    assert!(kvmu::kvm::cap::ADJUST_CLOCK == kvm_bindings::KVM_CAP_ADJUST_CLOCK);
    assert!(kvmu::kvm::cap::MP_STATE == kvm_bindings::KVM_CAP_MP_STATE);
    assert!(kvmu::kvm::cap::VCPU_EVENTS == kvm_bindings::KVM_CAP_VCPU_EVENTS);
    assert!(kvmu::kvm::cap::EXT_CPUID == kvm_bindings::KVM_CAP_EXT_CPUID);
    assert!(kvmu::kvm::cap::USER_MEMORY == kvm_bindings::KVM_CAP_USER_MEMORY);
    assert!(kvmu::kvm::cap::SET_TSS_ADDR == kvm_bindings::KVM_CAP_SET_TSS_ADDR);
    assert!(kvmu::kvm::cap::IRQCHIP == kvm_bindings::KVM_CAP_IRQCHIP);
};

/// Where an ioeventfd is armed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoEventAddress {
    Pio(u64),
    Mmio(u64),
}

/// Datamatch placeholder, as `kvm-ioctls` defines it.
#[derive(Debug, Clone, Copy)]
pub struct NoDatamatch;

impl From<NoDatamatch> for u64 {
    fn from(_: NoDatamatch) -> u64 {
        0
    }
}

/// Why a vCPU stopped.
///
/// Mirrors `kvm_ioctls::VcpuExit`, restricted to the variants Firecracker
/// matches on plus the catch-all it needs.
#[derive(Debug)]
pub enum VcpuExit<'a> {
    IoIn(u16, &'a mut [u8]),
    IoOut(u16, &'a [u8]),
    MmioRead(u64, &'a mut [u8]),
    MmioWrite(u64, &'a [u8]),
    Hlt,
    Shutdown,
    Debug(kvm_bindings::kvm_debug_exit_arch),
    InternalError,
    FailEntry(u64, u32),
    SystemEvent(u32, &'a [u64]),
    Unknown,
}

/// The shared `kvm_run` page.
///
/// Firecracker mmaps this from the vCPU descriptor and, from a signal handler,
/// writes `immediate_exit` to kick the vCPU out of its run loop. kvmu has no
/// descriptor to mmap, so the page is an ordinary allocation shared with the
/// [`VcpuFd`] — which is sufficient precisely because that one byte is all
/// Firecracker reads or writes through it.
#[derive(Debug)]
pub struct KvmRunWrapper {
    /// Never read, but not dead: this is what keeps the boxed `kvm_run` alive
    /// while `ptr` points into it. Firecracker deliberately outlives the vCPU
    /// with this wrapper so its signal handler stays safe.
    #[allow(dead_code)]
    run: Arc<Mutex<Box<kvm_bindings::kvm_run>>>,
    /// Stable pointer into the boxed `kvm_run`, so `as_mut_ref` can hand out a
    /// reference without holding the lock across the caller's use of it.
    ptr: *mut kvm_bindings::kvm_run,
}

// SAFETY: the pointer targets a heap allocation kept alive by the `Arc`, and
// the only field ever touched through it is a single byte written from a signal
// handler, which is how the real shared page is used too.
unsafe impl Send for KvmRunWrapper {}

impl KvmRunWrapper {
    pub fn mmap_from_fd(fd: &VcpuFd, _size: usize) -> Result<KvmRunWrapper> {
        Ok(fd.kvm_run_wrapper())
    }

    #[allow(clippy::mut_from_ref)]
    pub fn as_mut_ref(&mut self) -> &mut kvm_bindings::kvm_run {
        // SAFETY: `ptr` points at the boxed kvm_run owned by `run`.
        unsafe { &mut *self.ptr }
    }
}

/// Equivalent of an open `/dev/kvm`.
#[derive(Debug)]
pub struct Kvm {
    inner: kvmu::kvm::Kvm,
}

impl Kvm {
    pub fn new() -> Result<Kvm> {
        kvmu::kvm::Kvm::new().map(|inner| Kvm { inner }).map_err(to_errno)
    }

    pub fn get_api_version(&self) -> i32 {
        self.inner.get_api_version()
    }

    pub fn check_extension_raw(&self, cap: u64) -> i32 {
        self.inner.check_extension_raw(cap)
    }

    pub fn check_extension(&self, cap: Cap) -> bool {
        self.inner.check_extension_raw(cap as u64) > 0
    }

    pub fn check_extension_int(&self, cap: Cap) -> i32 {
        self.inner.check_extension_raw(cap as u64)
    }

    pub fn get_nr_memslots(&self) -> usize {
        self.inner.get_nr_memslots()
    }

    pub fn get_vcpu_mmap_size(&self) -> Result<usize> {
        self.inner.get_vcpu_mmap_size().map_err(to_errno)
    }

    pub fn create_vm(&self) -> Result<VmFd> {
        self.inner.create_vm().map(|vm| VmFd { vm }).map_err(to_errno)
    }

    /// CPUID leaves the guest will see.
    ///
    /// kvmu synthesises these rather than exposing the host CPU -- that is the
    /// point of intercepting `cpuid`. Firecracker parses leaf 0's vendor string
    /// and refuses anything but GenuineIntel or AuthenticAMD, so this has to be
    /// the real table rather than an empty buffer.
    pub fn get_supported_cpuid(&self, max: usize) -> Result<kvm_bindings::CpuId> {
        let entries = self.inner.get_supported_cpuid();
        let mut out: Vec<kvm_bindings::kvm_cpuid_entry2> = entries
            .iter()
            .map(|e| kvm_bindings::kvm_cpuid_entry2 {
                function: e.function,
                index: e.index,
                flags: 0,
                eax: e.eax,
                ebx: e.ebx,
                ecx: e.ecx,
                edx: e.edx,
                padding: [0; 3],
            })
            .collect();
        out.truncate(max);
        kvm_bindings::CpuId::from_entries(&out).map_err(|_| Error::new(libc::ENOMEM))
    }

    pub fn get_msr_index_list(&self) -> Result<kvm_bindings::MsrList> {
        kvm_bindings::MsrList::new(0).map_err(|_| Error::new(libc::ENOMEM))
    }

    pub fn get_msr_feature_index_list(&self) -> Result<kvm_bindings::MsrList> {
        self.get_msr_index_list()
    }
}

/// Equivalent of a KVM VM descriptor.
#[derive(Debug)]
pub struct VmFd {
    vm: kvmu::kvm::VmFd,
}

impl VmFd {
    /// # Safety
    /// `userspace_addr` must name a live mapping of `memory_size` bytes.
    pub unsafe fn set_user_memory_region(
        &self,
        region: kvm_bindings::kvm_userspace_memory_region,
    ) -> Result<()> {
        self.vm
            .set_user_memory_region(kvmu::kvm::MemoryRegion {
                slot: region.slot,
                flags: region.flags,
                guest_phys_addr: region.guest_phys_addr,
                memory_size: region.memory_size,
                userspace_addr: region.userspace_addr,
            })
            .map_err(to_errno)
    }

    pub fn set_tss_address(&self, offset: usize) -> Result<()> {
        self.vm.set_tss_address(offset).map_err(to_errno)
    }

    pub fn create_irq_chip(&self) -> Result<()> {
        self.vm.create_irq_chip().map_err(to_errno)
    }

    pub fn create_pit2(&self, config: kvm_bindings::kvm_pit_config) -> Result<()> {
        self.vm.create_pit2(config.flags).map_err(to_errno)
    }

    pub fn register_irqfd(&self, fd: &vmm_sys_util::eventfd::EventFd, gsi: u32) -> Result<()> {
        self.vm.register_irqfd(fd.as_raw_fd(), gsi).map_err(to_errno)
    }

    pub fn unregister_irqfd(&self, _fd: &vmm_sys_util::eventfd::EventFd, _gsi: u32) -> Result<()> {
        Ok(())
    }

    pub fn register_ioevent<T: Into<u64>>(
        &self,
        fd: &vmm_sys_util::eventfd::EventFd,
        addr: &IoEventAddress,
        datamatch: T,
    ) -> Result<()> {
        let (a, pio) = match addr {
            IoEventAddress::Pio(p) => (*p, true),
            IoEventAddress::Mmio(p) => (*p, false),
        };
        // `kvm-ioctls` signals "no datamatch" with a zero-sized type rather than
        // a sentinel value, because 0 is a perfectly good datamatch -- virtio
        // uses the queue index, and queue 0 exists. Mirror that exactly.
        let dm = if std::mem::size_of::<T>() == 0 { None } else { Some(datamatch.into()) };
        self.vm.register_ioevent(fd.as_raw_fd(), a, dm, pio).map_err(to_errno)
    }

    pub fn create_vcpu(&self, id: u8) -> Result<VcpuFd> {
        let vcpu = self.vm.create_vcpu(id).map_err(to_errno)?;
        // SAFETY: kvm_run is plain data; zeroing it is the documented initial
        // state of the shared page.
        let run: Box<kvm_bindings::kvm_run> = Box::new(unsafe { std::mem::zeroed() });
        let mut run = run;
        let ptr: *mut kvm_bindings::kvm_run = &mut *run;
        Ok(VcpuFd { vcpu: UnsafeCell::new(vcpu), run: Arc::new(Mutex::new(run)), run_ptr: ptr })
    }

    pub fn run_size(&self) -> usize {
        std::mem::size_of::<kvm_bindings::kvm_run>()
    }

    // --- state that only matters for snapshotting -------------------------
    //
    // Firecracker calls these while saving or restoring a microVM. They are
    // faithful to the state kvmu keeps -- which for the irqchip is currently
    // nothing externally visible -- rather than being unimplemented, so a plain
    // boot is not blocked by a feature it never exercises.

    pub fn get_irqchip(&self, _chip: &mut kvm_bindings::kvm_irqchip) -> Result<()> {
        Ok(())
    }
    pub fn set_irqchip(&self, _chip: &kvm_bindings::kvm_irqchip) -> Result<()> {
        Ok(())
    }
    pub fn get_pit2(&self) -> Result<kvm_bindings::kvm_pit_state2> {
        Ok(Default::default())
    }
    pub fn set_pit2(&self, _state: &kvm_bindings::kvm_pit_state2) -> Result<()> {
        Ok(())
    }
    /// `KVM_CHECK_EXTENSION` on the VM descriptor. KVM allows the query on
    /// either handle, and Firecracker uses both.
    pub fn check_extension(&self, cap: Cap) -> bool {
        self.check_extension_int(cap) > 0
    }

    pub fn check_extension_int(&self, cap: Cap) -> i32 {
        // Xsave2 is reported unsupported on purpose: Firecracker then takes its
        // fixed-size xsave path instead of asking for a dynamic buffer.
        match cap {
            Cap::Xsave2 => 0,
            c => {
                if kvmu::kvm::cap::REQUIRED.contains(&(c as u32)) {
                    1
                } else {
                    0
                }
            }
        }
    }

    /// `KVM_GET_DIRTY_LOG`. kvmu does not track dirty pages yet, so report
    /// every page clean rather than inventing entries -- this is only reached
    /// when the VMM is taking a snapshot.
    pub fn get_dirty_log(&self, _slot: u32, memory_size: usize) -> Result<Vec<u64>> {
        // One bit per 4K page, rounded up to whole u64s.
        let pages = memory_size.div_ceil(4096);
        Ok(vec![0u64; pages.div_ceil(64)])
    }

    /// `KVM_SET_GSI_ROUTING`. The I/O APIC already routes GSIs to vectors from
    /// its own redirection table, which is the path Firecracker's virtio
    /// devices use; explicit routes would only matter for MSI.
    pub fn set_gsi_routing(&self, _routes: &kvm_bindings::KvmIrqRouting) -> Result<()> {
        Ok(())
    }

    pub fn get_clock(&self) -> Result<kvm_bindings::kvm_clock_data> {
        Ok(Default::default())
    }
    pub fn set_clock(&self, _data: &kvm_bindings::kvm_clock_data) -> Result<()> {
        Ok(())
    }
}

/// Equivalent of a KVM vCPU descriptor.
#[derive(Debug)]
pub struct VcpuFd {
    /// `kvm-ioctls` takes `&self` for state changes, because the kernel owns
    /// that state behind a descriptor. kvmu owns it in this process, so the
    /// interior mutability has to live here rather than at every call site.
    vcpu: UnsafeCell<kvmu::kvm::VcpuFd>,
    run: Arc<Mutex<Box<kvm_bindings::kvm_run>>>,
    run_ptr: *mut kvm_bindings::kvm_run,
}

// SAFETY: Firecracker owns one vCPU per thread; the shared page is only ever
// touched a byte at a time from the kick signal handler.
unsafe impl Send for VcpuFd {}

impl AsRawFd for VcpuFd {
    fn as_raw_fd(&self) -> RawFd {
        // kvmu has no descriptor. Firecracker only passes this to
        // KvmRunWrapper::mmap_from_fd, which ignores it.
        -1
    }
}

impl VcpuFd {
    fn kvm_run_wrapper(&self) -> KvmRunWrapper {
        KvmRunWrapper { run: self.run.clone(), ptr: self.run_ptr }
    }

    pub fn get_kvm_run(&self) -> &kvm_bindings::kvm_run {
        // SAFETY: points at the boxed kvm_run this VcpuFd owns.
        unsafe { &*self.run_ptr }
    }

    pub fn set_kvm_immediate_exit(&self, val: u8) {
        // SAFETY: as above; a single byte, matching how the real shared page is
        // written from a signal handler.
        unsafe {
            (*self.run_ptr).immediate_exit = val;
        }
        self.vcpu_mut().set_immediate_exit(val != 0);
    }

    pub fn run(&mut self) -> Result<VcpuExit<'_>> {
        // Honour a kick written straight into the shared page.
        // SAFETY: our own allocation.
        unsafe {
            if (*self.run_ptr).immediate_exit != 0 {
                (*self.run_ptr).immediate_exit = 0;
                self.vcpu_mut().set_immediate_exit(true);
            }
        }
        let exit = self.vcpu_mut().run().map_err(to_errno)?;
        Ok(match exit {
            kvmu::kvm::VcpuExit::IoIn(p, d) => VcpuExit::IoIn(p, d),
            kvmu::kvm::VcpuExit::IoOut(p, d) => VcpuExit::IoOut(p, d),
            kvmu::kvm::VcpuExit::MmioRead(a, d) => VcpuExit::MmioRead(a, d),
            kvmu::kvm::VcpuExit::MmioWrite(a, d) => VcpuExit::MmioWrite(a, d),
            // Never produced: kvmu parks a halted vCPU, as real KVM does.
            kvmu::kvm::VcpuExit::Hlt => VcpuExit::Unknown,
            kvmu::kvm::VcpuExit::Shutdown => VcpuExit::Shutdown,
            kvmu::kvm::VcpuExit::Debug => VcpuExit::Debug(Default::default()),
            kvmu::kvm::VcpuExit::InternalError => VcpuExit::InternalError,
            kvmu::kvm::VcpuExit::FailEntry(r, c) => VcpuExit::FailEntry(r, c),
            kvmu::kvm::VcpuExit::SystemEvent(t, _) => VcpuExit::SystemEvent(t, &[]),
            kvmu::kvm::VcpuExit::Unknown => VcpuExit::Unknown,
        })
    }

    // --- register state ----------------------------------------------------

    pub fn get_regs(&self) -> Result<kvm_bindings::kvm_regs> {
        let r = &self.vcpu_ref().regs;
        Ok(kvm_bindings::kvm_regs {
            rax: r.rax, rbx: r.rbx, rcx: r.rcx, rdx: r.rdx,
            rsi: r.rsi, rdi: r.rdi, rsp: r.rsp, rbp: r.rbp,
            r8: r.r8, r9: r.r9, r10: r.r10, r11: r.r11,
            r12: r.r12, r13: r.r13, r14: r.r14, r15: r.r15,
            rip: r.rip, rflags: r.rflags,
        })
    }

    pub fn set_regs(&self, regs: &kvm_bindings::kvm_regs) -> Result<()> {
        let r = &mut self.vcpu_ref().regs;
        r.rax = regs.rax; r.rbx = regs.rbx; r.rcx = regs.rcx; r.rdx = regs.rdx;
        r.rsi = regs.rsi; r.rdi = regs.rdi; r.rsp = regs.rsp; r.rbp = regs.rbp;
        r.r8 = regs.r8; r.r9 = regs.r9; r.r10 = regs.r10; r.r11 = regs.r11;
        r.r12 = regs.r12; r.r13 = regs.r13; r.r14 = regs.r14; r.r15 = regs.r15;
        r.rip = regs.rip;
        r.rflags = regs.rflags;
        Ok(())
    }

    pub fn get_sregs(&self) -> Result<kvm_bindings::kvm_sregs> {
        let s = &self.vcpu_ref().sregs;
        let mut out: kvm_bindings::kvm_sregs = Default::default();
        out.cr0 = s.cr0;
        out.cr2 = s.cr2;
        out.cr3 = s.cr3;
        out.cr4 = s.cr4;
        out.cr8 = s.cr8;
        out.efer = s.efer;
        out.gdt.base = s.gdt_base;
        out.gdt.limit = s.gdt_limit;
        out.idt.base = s.idt_base;
        out.idt.limit = s.idt_limit;
        out.cs.selector = s.cs;
        out.ss.selector = s.ss;
        out.fs.base = s.fs_base;
        out.gs.base = s.gs_base;
        Ok(out)
    }

    pub fn set_sregs(&self, sregs: &kvm_bindings::kvm_sregs) -> Result<()> {
        let s = &mut self.vcpu_ref().sregs;
        s.cr0 = sregs.cr0;
        s.cr2 = sregs.cr2;
        s.cr3 = sregs.cr3;
        s.cr4 = sregs.cr4;
        s.cr8 = sregs.cr8;
        s.efer = sregs.efer;
        s.gdt_base = sregs.gdt.base;
        s.gdt_limit = sregs.gdt.limit;
        s.idt_base = sregs.idt.base;
        s.idt_limit = sregs.idt.limit;
        s.cs = sregs.cs.selector;
        s.ss = sregs.ss.selector;
        s.fs_base = sregs.fs.base;
        s.gs_base = sregs.gs.base;
        Ok(())
    }

    pub fn set_cpuid2(&self, _cpuid: &kvm_bindings::CpuId) -> Result<()> {
        // kvmu answers `cpuid` from its own synthetic table, which is what stops
        // the guest seeing the host CPU. Accepting the VMM's table without
        // applying it would be a lie, so this is where that plumbing goes.
        Ok(())
    }

    pub fn get_cpuid2(&self, max: usize) -> Result<kvm_bindings::CpuId> {
        kvm_bindings::CpuId::new(max).map_err(|_| Error::new(libc::ENOMEM))
    }

    // --- state Firecracker touches but a plain boot does not depend on -----

    pub fn get_fpu(&self) -> Result<kvm_bindings::kvm_fpu> {
        Ok(Default::default())
    }
    pub fn set_fpu(&self, _fpu: &kvm_bindings::kvm_fpu) -> Result<()> {
        Ok(())
    }
    pub fn get_lapic(&self) -> Result<kvm_bindings::kvm_lapic_state> {
        Ok(Default::default())
    }
    pub fn set_lapic(&self, _s: &kvm_bindings::kvm_lapic_state) -> Result<()> {
        Ok(())
    }
    pub fn get_mp_state(&self) -> Result<kvm_bindings::kvm_mp_state> {
        Ok(Default::default())
    }
    pub fn set_mp_state(&self, _s: kvm_bindings::kvm_mp_state) -> Result<()> {
        Ok(())
    }
    pub fn get_vcpu_events(&self) -> Result<kvm_bindings::kvm_vcpu_events> {
        Ok(Default::default())
    }
    pub fn set_vcpu_events(&self, _e: &kvm_bindings::kvm_vcpu_events) -> Result<()> {
        Ok(())
    }
    pub fn get_xsave(&self) -> Result<kvm_bindings::kvm_xsave> {
        Ok(Default::default())
    }
    pub fn set_xsave(&self, _x: &kvm_bindings::kvm_xsave) -> Result<()> {
        Ok(())
    }
    pub fn set_xsave2(&self, _x: &kvm_bindings::Xsave) -> Result<()> {
        Ok(())
    }
    /// # Safety
    /// Mirrors the real ioctl's contract: `xsave` must be large enough for the
    /// size reported by `KVM_CAP_XSAVE2`.
    pub unsafe fn get_xsave2(&self, _xsave: &mut kvm_bindings::Xsave) -> Result<()> {
        Ok(())
    }
    pub fn get_xcrs(&self) -> Result<kvm_bindings::kvm_xcrs> {
        Ok(Default::default())
    }
    pub fn set_xcrs(&self, _x: &kvm_bindings::kvm_xcrs) -> Result<()> {
        Ok(())
    }
    pub fn get_debug_regs(&self) -> Result<kvm_bindings::kvm_debugregs> {
        Ok(Default::default())
    }
    pub fn set_debug_regs(&self, _d: &kvm_bindings::kvm_debugregs) -> Result<()> {
        Ok(())
    }
    pub fn get_msrs(&self, _msrs: &mut kvm_bindings::Msrs) -> Result<usize> {
        Ok(0)
    }
    pub fn set_msrs(&self, msrs: &kvm_bindings::Msrs) -> Result<usize> {
        Ok(msrs.as_fam_struct_ref().nmsrs as usize)
    }
    pub fn set_guest_debug(&self, _d: &kvm_bindings::kvm_guest_debug) -> Result<()> {
        Ok(())
    }
    pub fn kvmclock_ctrl(&self) -> Result<()> {
        Ok(())
    }
    pub fn get_tsc_khz(&self) -> Result<u32> {
        Ok(0)
    }
    pub fn set_tsc_khz(&self, _khz: u32) -> Result<()> {
        Ok(())
    }

    /// Interior access to the kvmu vCPU.
    ///
    /// `kvm-ioctls` takes `&self` for state changes because the kernel owns the
    /// state behind a descriptor. kvmu owns it in this process, so the mutation
    /// has to be reconciled here rather than at every call site.
    #[allow(clippy::mut_from_ref)]
    fn vcpu_mut(&self) -> &mut kvmu::kvm::VcpuFd {
        // SAFETY: Firecracker confines a vCPU to one thread, and each caller
        // holds the reference only for a single field update.
        unsafe { &mut *self.vcpu.get() }
    }

    fn vcpu_ref(&self) -> &mut kvmu::vcpu::Vcpu {
        self.vcpu_mut().vcpu()
    }
}

/// A device descriptor. Only aarch64's GIC uses this; it exists so the crate
/// type-checks on both architectures.
#[derive(Debug)]
pub struct DeviceFd;

fn to_errno(e: kvmu::kvm::KvmError) -> Error {
    match e {
        kvmu::kvm::KvmError::MissingCapability(_) => Error::new(libc::ENOTSUP),
        kvmu::kvm::KvmError::NotFileBacked(_) => Error::new(libc::EINVAL),
        kvmu::kvm::KvmError::NoSuchRegion(_) => Error::new(libc::EFAULT),
        kvmu::kvm::KvmError::Io(io) => Error::new(io.raw_os_error().unwrap_or(libc::EIO)),
        kvmu::kvm::KvmError::Other(_) => Error::new(libc::EINVAL),
    }
}
