//! The KVM object model, as Firecracker actually uses it.
//!
//! This is not a guess at the ABI. Firecracker v1.13.1's source was read and its
//! `kvm-ioctls` call surface enumerated (it pins `kvm-ioctls 0.23` /
//! `kvm-bindings 0.13`); the types and methods here mirror that surface and its
//! ordering, so the eventual `[patch]` crate is a thin translation rather than a
//! redesign.
//!
//! ```text
//!   Kvm::new()                      -> api version, then 14 capability checks
//!   kvm.create_vm()                 -> VmFd
//!   vm.set_tss_address(0xfffbd000)
//!   vm.create_irq_chip()            -> LAPIC + PIC + I/O APIC
//!   vm.create_pit2(SPEAKER_DUMMY)   -> PIT, and port 0x61 stops exiting
//!   vm.set_user_memory_region(..)   -> guest RAM
//!   vm.create_vcpu(0)               -> VcpuFd
//!   vcpu.set_cpuid2 / set_sregs / set_regs
//!   loop { match vcpu.run()? { .. } }
//! ```
//!
//! # Two constraints this layer has to enforce
//!
//! **Guest RAM must be file-backed and shared**, because the shadow MMU aliases
//! every guest frame at a second host address and a private anonymous mapping
//! cannot be aliased. The VMM does not have to know that: [`adopt_region`]
//! replaces the VMM's mapping *in place* with a `memfd` of the same size,
//! preserving its contents, so the VMM keeps using the same `userspace_addr`
//! and needs no source change.
//!
//! (Recovering the descriptor from `/proc/self/map_files` instead would be
//! tidier, but those symlinks are `EPERM` to an unprivileged process -- measured
//! on the target host, listing works and `open()` does not.)
//!
//! **`Hlt` must never reach the VMM.** Firecracker treats `VcpuExit::Hlt` as an
//! error, because real KVM parks a halted vCPU internally until an interrupt
//! arrives. [`VcpuFd::run`] does the same.

use std::io;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::exit::{Exit, IoDir};
use crate::mem::MemSlot;
use crate::vcpu::{Arena, IrqLine, Vcpu};

/// `KVM_API_VERSION`. Firecracker refuses to start unless this matches exactly.
pub const KVM_API_VERSION: i32 = 12;

/// `kvm_pit_config.flags`: emulate a dummy speaker port so that writes to 0x61
/// do not exit to userspace.
pub const KVM_PIT_SPEAKER_DUMMY: u32 = 2;

/// The TSS address Firecracker asks for.
pub const KVM_TSS_ADDRESS: u64 = 0xfffb_d000;

/// The capability numbers Firecracker checks, in its own order. The list is
/// `DEFAULT_CAPABILITIES` in `src/vmm/src/arch/x86_64/kvm.rs`; the values are
/// `KVM_CAP_*` from `linux/kvm.h`.
///
/// These are not guessable -- the numbering is historical, not grouped. An
/// early version of this file guessed `XSAVE`/`XCRS` as 70/71 and Firecracker
/// aborted with "Missing KVM capabilities: 0x38". The facade crate now derives
/// its `Cap` enum from `kvm_bindings` so the two cannot drift again.
pub mod cap {
    pub const IRQCHIP: u32 = 0;
    pub const IOEVENTFD: u32 = 36;
    pub const IRQFD: u32 = 32;
    pub const USER_MEMORY: u32 = 3;
    pub const SET_TSS_ADDR: u32 = 4;
    pub const PIT2: u32 = 33;
    pub const PIT_STATE2: u32 = 35;
    pub const ADJUST_CLOCK: u32 = 39;
    pub const DEBUGREGS: u32 = 50;
    pub const MP_STATE: u32 = 14;
    pub const VCPU_EVENTS: u32 = 41;
    pub const XCRS: u32 = 56;
    pub const XSAVE: u32 = 55;
    pub const EXT_CPUID: u32 = 7;

    /// Everything Firecracker requires. Failing any one of these aborts boot.
    pub const REQUIRED: [u32; 14] = [
        IRQCHIP,
        IOEVENTFD,
        IRQFD,
        USER_MEMORY,
        SET_TSS_ADDR,
        PIT2,
        PIT_STATE2,
        ADJUST_CLOCK,
        DEBUGREGS,
        MP_STATE,
        VCPU_EVENTS,
        XCRS,
        XSAVE,
        EXT_CPUID,
    ];
}

/// Mirrors `kvm_userspace_memory_region`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct MemoryRegion {
    pub slot: u32,
    pub flags: u32,
    pub guest_phys_addr: u64,
    pub memory_size: u64,
    pub userspace_addr: u64,
}

/// Why a vCPU stopped, matching the `VcpuExit` variants Firecracker matches on.
///
/// The borrow of the data buffer is deliberate: `kvm-ioctls` hands out a slice
/// into the shared `kvm_run` page, and an I/O *read* is completed by writing
/// into it before the next `run()`.
#[derive(Debug, PartialEq, Eq)]
pub enum VcpuExit<'a> {
    IoIn(u16, &'a mut [u8]),
    IoOut(u16, &'a [u8]),
    MmioRead(u64, &'a mut [u8]),
    MmioWrite(u64, &'a [u8]),
    Hlt,
    Shutdown,
    Debug,
    InternalError,
    FailEntry(u64, u32),
    SystemEvent(u32, &'a [u64]),
    Unknown,
}

#[derive(Debug, thiserror::Error)]
pub enum KvmError {
    #[error("missing KVM capability {0:#x}")]
    MissingCapability(u32),
    #[error("guest memory at {0:#x} is not file-backed; the shadow MMU needs a memfd")]
    NotFileBacked(u64),
    #[error("no memory region covers host address {0:#x}")]
    NoSuchRegion(u64),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("{0}")]
    Other(&'static str),
}

/// Equivalent of an open `/dev/kvm`.
#[derive(Debug, Default)]
pub struct Kvm;

/// The name guest RAM's memfd carries in `/proc/self/maps`.
///
/// Shared rather than spelled twice: PKU isolation identifies guest memory by
/// this name so it can refuse to tag it, and a silent rename would re-introduce
/// a bug that presents as the guest faulting on its own RAM.
pub const GUEST_RAM_MEMFD: &std::ffi::CStr = c"kvmu-guest-ram";

/// Whether the operator asked for PKU isolation.
///
/// Read in two places that must agree -- the key is allocated in `Kvm::new` and
/// used in `create_vcpu` -- so the test lives in one function.
pub fn isolation_requested() -> bool {
    std::env::var_os("KVMU_ISOLATE").is_some_and(|v| !v.is_empty())
}

impl Kvm {
    /// Firecracker's first contact with KVM -- and the last moment it is still
    /// single-threaded, which is the only moment the isolation key can usefully
    /// be allocated. See [`crate::pkey::arm_early`]; nothing is tagged here.
    pub fn new() -> Result<Kvm, KvmError> {
        if isolation_requested() {
            crate::pkey::arm_early();
        }
        Ok(Kvm)
    }

    pub fn get_api_version(&self) -> i32 {
        KVM_API_VERSION
    }

    /// `KVM_CHECK_EXTENSION`. Zero means unsupported, which is how Firecracker
    /// decides whether to abort.
    pub fn check_extension_raw(&self, cap: u64) -> i32 {
        if cap::REQUIRED.contains(&(cap as u32)) {
            1
        } else {
            0
        }
    }

    pub fn check_extension(&self, cap: u32) -> bool {
        self.check_extension_raw(cap as u64) > 0
    }

    /// Firecracker sizes its slot bookkeeping from this.
    pub fn get_nr_memslots(&self) -> usize {
        32
    }

    /// The size of the shared `kvm_run` page. We do not use a shared page, but
    /// the value has to be plausible because the VMM mmaps it.
    pub fn get_vcpu_mmap_size(&self) -> Result<usize, KvmError> {
        Ok(4096)
    }

    /// The CPUID leaves the guest will see.
    ///
    /// These are kvmu's **synthetic** values, not the host's -- intercepting
    /// `cpuid` so the guest cannot see the real CPU is one of the design's
    /// four interception mechanisms. Firecracker reads this to build its own
    /// template and rejects any vendor other than GenuineIntel/AuthenticAMD.
    pub fn get_supported_cpuid(&self) -> Vec<crate::vcpu::CpuidEntry> {
        crate::vcpu::default_cpuid()
    }

    pub fn create_vm(&self) -> Result<VmFd, KvmError> {
        self.create_vm_with_layout(VmLayout::default())
    }

    /// Create a VM with an explicit host-address-space layout. Needed when a
    /// single process hosts more than one VM, which the default 16TB window
    /// cannot accommodate.
    pub fn create_vm_with_layout(&self, layout: VmLayout) -> Result<VmFd, KvmError> {
        Ok(VmFd { inner: Arc::new(Mutex::new(VmState { layout, ..Default::default() })) })
    }
}

#[derive(Debug, Default)]
struct VmState {
    layout: VmLayout,
    slots: Vec<MemSlot>,
    /// `(guest_phys_addr, memory_size, fd, offset)` for shadow backing.
    backings: Vec<(u64, u64, RawFd, u64)>,
    irqchip: bool,
    pit: bool,
    tss_address: u64,
    /// Registered `irqfd`s: eventfd -> GSI.
    irqfds: Vec<(RawFd, u32)>,
    /// Registered `ioeventfd`s: `(eventfd, address, datamatch, is_pio)`.
    /// `datamatch: None` fires on any write, as `KVM_IOEVENTFD_FLAG_DATAMATCH`
    /// being clear does.
    ioeventfds: Vec<(RawFd, u64, Option<u64>, bool)>,
    /// Bumped on every memory-map change, so a vCPU can tell its view is stale.
    generation: u64,
}

/// Equivalent of a KVM VM file descriptor.
#[derive(Debug, Clone)]
pub struct VmFd {
    inner: Arc<Mutex<VmState>>,
}

impl VmFd {
    /// `KVM_SET_USER_MEMORY_REGION`.
    ///
    /// # Safety
    /// `userspace_addr` must name a live mapping of at least `memory_size`
    /// bytes, as the real ioctl requires.
    pub unsafe fn set_user_memory_region(&self, region: MemoryRegion) -> Result<(), KvmError> {
        let mut vm = self.inner.lock().unwrap();
        vm.slots.retain(|s| s.slot != region.slot);
        vm.backings.retain(|b| b.0 != region.guest_phys_addr);
        if region.memory_size == 0 {
            vm.generation += 1;
            return Ok(());
        }

        // Re-back the VMM's mapping with a memfd so the shadow MMU can alias
        // it. Contents are preserved, and the VMM's address does not move.
        let fd = adopt_region(region.userspace_addr, region.memory_size)
            .map_err(|_| KvmError::NotFileBacked(region.userspace_addr))?;
        let offset = 0;

        vm.slots.push(MemSlot {
            slot: region.slot,
            flags: region.flags,
            guest_phys_addr: region.guest_phys_addr,
            memory_size: region.memory_size,
            userspace_addr: region.userspace_addr,
        });
        vm.backings.push((region.guest_phys_addr, region.memory_size, fd, offset));
        vm.generation += 1;
        Ok(())
    }

    pub fn set_tss_address(&self, addr: usize) -> Result<(), KvmError> {
        self.inner.lock().unwrap().tss_address = addr as u64;
        Ok(())
    }

    /// `KVM_CREATE_IRQCHIP`: the LAPIC, the 8259 pair and the I/O APIC.
    pub fn create_irq_chip(&self) -> Result<(), KvmError> {
        self.inner.lock().unwrap().irqchip = true;
        Ok(())
    }

    /// `KVM_CREATE_PIT2`.
    pub fn create_pit2(&self, _flags: u32) -> Result<(), KvmError> {
        self.inner.lock().unwrap().pit = true;
        Ok(())
    }

    /// `KVM_IRQFD`: asserting `fd` raises `gsi`.
    pub fn register_irqfd(&self, fd: RawFd, gsi: u32) -> Result<(), KvmError> {
        self.inner.lock().unwrap().irqfds.push((fd, gsi));
        Ok(())
    }

    /// `KVM_IOEVENTFD`: a guest write to `addr` signals `fd` without an exit.
    pub fn register_ioevent(
        &self,
        fd: RawFd,
        addr: u64,
        datamatch: Option<u64>,
        pio: bool,
    ) -> Result<(), KvmError> {
        self.inner.lock().unwrap().ioeventfds.push((fd, addr, datamatch, pio));
        Ok(())
    }

    /// Registered irqfds, so a VMM-side poller can translate eventfd -> GSI.
    pub fn irqfds(&self) -> Vec<(RawFd, u32)> {
        self.inner.lock().unwrap().irqfds.clone()
    }

    /// `KVM_CREATE_VCPU`.
    ///
    /// The arena is where guest code runs when unpaged; once the guest turns on
    /// paging the shadow window takes over.
    pub fn create_vcpu(&self, _id: u8) -> Result<VcpuFd, KvmError> {
        let vm = self.inner.lock().unwrap();

        let arena = Arena::new(vm.layout.arena_base, vm.layout.arena_len)?;
        let mut vcpu = Vcpu::new(arena);

        // Firecracker creates its vCPUs *before* it registers guest memory
        // (builder.rs: create_vcpus then register_memory_regions), so there may
        // be nothing to copy yet. `sync_memory` picks it up later.
        let mut shadow =
            crate::mmu::Shadow::reserve(vm.layout.shadow_base, vm.layout.shadow_len)?;
        shadow.set_user_range(vm.layout.user_va_start, vm.layout.user_va_end);
        vcpu.attach_shadow(shadow);

        // Without this the guest sees the *host* CPU, because `cpuid` simply
        // does not trap. Nothing else reports the mistake.
        vcpu.enable_cpuid_faulting();

        // Opt-in for now. Tagging is process-wide and anything the VMM maps
        // afterwards stays reachable, so this is not yet a claim that a hostile
        // guest is contained -- see PROGRESS.md.
        if isolation_requested() {
            vcpu.request_pkey_isolation();
        }

        if vm.irqchip {
            vcpu.attach_lapic();
            vcpu.attach_ioapic();
        }
        if vm.pit {
            vcpu.attach_legacy_timer();
        }

        let irq = vcpu.irq_line();
        drop(vm);
        let mut fd = VcpuFd {
            vcpu,
            vm: self.inner.clone(),
            synced_generation: u64::MAX,
            irq,
            io_data: [0u8; 8],
            io_len: 0,
            immediate_exit: Arc::new(AtomicBool::new(false)),
            halted: false,
            completion_pending: false,
            tick_stop: None,
            irqfd_poller: None,
        };
        fd.sync_memory()?;
        Ok(fd)
    }
}

/// Where a VM's arena and shadow window live in the host address space.
///
/// This belongs to the **VM**, not the vCPU: every vCPU of a VM shares one guest
/// address space, so they must shadow the same window. (Only one vCPU is
/// supported today; SMP will need `Shadow` shared behind an `Arc` rather than
/// owned by the vCPU.)
///
/// The window has to start **low**, not at some convenient high base: a guest
/// begins execution identity-mapped, so its first virtual addresses are
/// Firecracker's own boot layout -- zero page at `0x7000`, boot stack at
/// `0x8ff0`, page tables at `0x9000`, kernel at `0x1000000`. A window based at
/// 16TB does not contain any of them, and the first `push` onto the guest stack
/// faults somewhere the signal handler refuses to service.
///
/// That in turn requires the host's `vm.mmap_min_addr` to be at most 0x1000,
/// because those addresses are below the usual 64KB floor:
///
/// ```text
/// sudo sysctl -w vm.mmap_min_addr=4096
/// ```
///
/// The window must also reach high enough to cover the guest kernel's *whole*
/// layout, not just its text. The low-half port puts the direct map at 16TB,
/// vmalloc at 32TB and vmemmap at 48TB (PROGRESS.md §5), and the very first
/// thing `x86_64_start_kernel` does is `copy_bootdata`, which reads through
/// `__va(real_mode_data)` -- i.e. `0x7000 + PAGE_OFFSET`, at 16TB exactly. A
/// window ending at 16TB stops one byte short of the first direct-map access a
/// guest kernel ever makes.
///
/// 64TB therefore covers everything, and stays under 2^47 and clear of where
/// Linux places a PIE binary, its heap and the shared libraries -- which is what
/// lets `MAP_FIXED_NOREPLACE` succeed. That is also why one process hosts one VM
/// by default, as Firecracker does anyway.
#[derive(Debug, Clone, Copy)]
pub struct VmLayout {
    pub arena_base: u64,
    pub arena_len: usize,
    pub shadow_base: u64,
    pub shadow_len: u64,
    /// The guest's user address range, `[start, end)`.
    ///
    /// Everything outside it is kernel and is shared by every address space, so
    /// a CR3 write need not drop it -- which is what the low-half layout makes
    /// checkable: kernel text and modules sit *below* this band and the direct
    /// map, vmalloc and vmemmap *above* it.
    pub user_va_start: u64,
    pub user_va_end: u64,
}

impl Default for VmLayout {
    fn default() -> Self {
        VmLayout {
            // Above the shadow window, so the two cannot overlap.
            arena_base: 0x0000_5000_0000_0000,
            arena_len: 1 << 20,
            shadow_base: 0x1000,
            shadow_len: 0x0000_4000_0000_0000 - 0x1000,
            // CONFIG_DEFAULT_MMAP_MIN_ADDR and task_size_max() from
            // kernel/lowhalf.sh: 512GB up to just under PAGE_OFFSET (16TB).
            user_va_start: 0x0000_0080_0000_0000,
            user_va_end: 0x0000_0fff_ffff_f000,
        }
    }
}

/// Equivalent of a KVM vCPU file descriptor.
pub struct VcpuFd {
    vcpu: Box<Vcpu>,
    /// Shared VM state, so a memory map registered after this vCPU was created
    /// still reaches it.
    vm: Arc<Mutex<VmState>>,
    synced_generation: u64,
    irq: IrqLine,
    /// Backing for the borrowed slice in [`VcpuExit`], standing in for the data
    /// field of the shared `kvm_run` page.
    io_data: [u8; 8],
    io_len: usize,
    immediate_exit: Arc<AtomicBool>,
    /// The guest executed `hlt` and is parked until an interrupt arrives.
    halted: bool,
    /// The last exit was a read whose value the VMM writes into `io_data`, and
    /// which must be applied to the guest before it runs again. This is KVM's
    /// completion protocol: the VMM answers by filling the buffer, not by
    /// calling anything.
    completion_pending: bool,
    /// Stop flag for the tick thread, cleared when this vCPU is dropped.
    tick_stop: Option<Arc<AtomicBool>>,
    /// Stop flag for the `irqfd` poller.
    irqfd_poller: Option<Arc<AtomicBool>>,
}

impl std::fmt::Debug for VcpuFd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VcpuFd")
            .field("halted", &self.halted)
            .field("rip", &self.vcpu.regs.rip)
            .finish_non_exhaustive()
    }
}

impl VcpuFd {
    /// Direct access to the underlying vCPU, for state that has no ioctl here
    /// yet and for tests.
    pub fn vcpu(&mut self) -> &mut Vcpu {
        &mut self.vcpu
    }

    pub fn irq_line(&self) -> IrqLine {
        self.irq.clone()
    }

    /// `KVM_SET_IMMEDIATE_EXIT`, which Firecracker uses to break a vCPU out of
    /// its run loop.
    pub fn set_immediate_exit(&self, v: bool) {
        self.immediate_exit.store(v, Ordering::SeqCst);
    }

    /// True while the guest is parked in `hlt`.
    pub fn is_halted(&self) -> bool {
        self.halted
    }

    /// Bring this vCPU's view of guest memory up to date with the VM's.
    ///
    /// Needed because KVM lets a VMM register memory at any point, and
    /// Firecracker in particular creates its vCPUs first. Cheap when nothing has
    /// changed: one atomic-ish generation compare under the VM lock.
    fn sync_memory(&mut self) -> Result<(), KvmError> {
        let vm = self.vm.lock().unwrap();
        if vm.generation == self.synced_generation {
            return Ok(());
        }
        for slot in &vm.slots {
            self.vcpu
                .mem
                .set_slot(*slot)
                .map_err(|_| KvmError::Other("overlapping memory slot"))?;
        }
        if let Some(shadow) = self.vcpu.shadow_mut() {
            shadow.clear_backings();
            for (gpa, len, fd, off) in &vm.backings {
                shadow.add_backing(*gpa, *len, *fd, *off);
            }
        }
        self.synced_generation = vm.generation;
        Ok(())
    }

    /// Start the thread that gives this vCPU a heartbeat.
    ///
    /// Real KVM advances a guest's timers in the kernel, so a VMM never has to
    /// arrange for one -- Firecracker accordingly has no timer thread to lend
    /// us. Without a heartbeat a guest that spins on `jiffies` (which is
    /// precisely what `calibrate_delay()` does, and it takes no exits at all
    /// while doing so) would never see the tick that ends the spin.
    ///
    /// The thread does not touch device state itself: it only delivers
    /// `KICK_SIGNAL` to the vCPU thread, and the vCPU services its own clock
    /// from the trap handler. That keeps every device mutation on the thread
    /// that owns it. A kick landing while the vCPU is in host code is ignored
    /// by the dispatcher, so this is safe at any moment.
    fn start_tick_thread(&mut self) {
        if self.tick_stop.is_some() {
            return;
        }
        let stop = Arc::new(AtomicBool::new(false));
        self.tick_stop = Some(stop.clone());

        let pid = std::process::id() as i64;
        // SAFETY: gettid has no failure mode and no arguments.
        let tid = unsafe { libc::syscall(libc::SYS_gettid) };
        let _ = std::thread::Builder::new().name("kvmu-tick".into()).spawn(move || {
            // 1kHz: finer than any HZ a guest is likely to pick, and the tick
            // itself is derived from real time rather than from this period, so
            // being early or late only costs latency, never accuracy.
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(std::time::Duration::from_millis(1));
                // SAFETY: signalling a thread in our own process. ESRCH once
                // the vCPU thread is gone is harmless and ends the loop below.
                let r = unsafe {
                    libc::syscall(libc::SYS_tgkill, pid, tid, crate::vcpu::KICK_SIGNAL as i64)
                };
                if r != 0 {
                    break;
                }
            }
        });
    }

    /// The VM this vCPU belongs to, for registering devices against it.
    pub fn vm(&self) -> VmFd {
        VmFd { inner: self.vm.clone() }
    }

    /// Does a guest write hit a registered `ioeventfd`? If so, signal it and
    /// tell the caller not to exit.
    ///
    /// This is the whole point of an ioeventfd: virtio's queue-notify write
    /// becomes an eventfd wakeup for the device thread instead of a round trip
    /// out to the VMM and back. Without it every notify is a full exit, which is
    /// why `irqfd`/`ioeventfd` had to exist before a block device was viable.
    fn ioeventfd_hit(&self, addr: u64, pio: bool, value: u64) -> bool {
        let regs = {
            let vm = self.vm.lock().unwrap();
            vm.ioeventfds.clone()
        };
        for (fd, a, dm, is_pio) in regs {
            if a != addr || is_pio != pio {
                continue;
            }
            // No datamatch means any write fires, exactly as a clear
            // KVM_IOEVENTFD_FLAG_DATAMATCH does.
            if dm.is_some_and(|d| d != value) {
                continue;
            }
            let one: u64 = 1;
            // SAFETY: writing the 8-byte counter an eventfd expects.
            unsafe {
                libc::write(fd, &one as *const u64 as *const libc::c_void, 8);
            }
            return true;
        }
        false
    }

    /// Start the thread that turns `irqfd` writes into guest interrupts.
    ///
    /// Real KVM does this inside the kernel, so a VMM never polls its own
    /// irqfds -- it just writes them and expects an interrupt to appear. The
    /// poller re-reads the registration list each pass so devices added after
    /// the vCPU started are picked up.
    fn start_irqfd_poller(&mut self) {
        if self.irqfd_poller.is_some() {
            return;
        }
        let stop = Arc::new(AtomicBool::new(false));
        self.irqfd_poller = Some(stop.clone());

        let vm = self.vm.clone();
        let gsi = self.vcpu.gsi_line();
        let pid = std::process::id() as i64;
        // SAFETY: gettid cannot fail.
        let tid = unsafe { libc::syscall(libc::SYS_gettid) };

        let _ = std::thread::Builder::new().name("kvmu-irqfd".into()).spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let fds: Vec<(RawFd, u32)> = {
                    let vm = vm.lock().unwrap();
                    vm.irqfds.clone()
                };
                if fds.is_empty() {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                    continue;
                }
                let mut pfds: Vec<libc::pollfd> = fds
                    .iter()
                    .map(|(fd, _)| libc::pollfd { fd: *fd, events: libc::POLLIN, revents: 0 })
                    .collect();
                // A short timeout rather than an indefinite wait, so a
                // registration made after this pass is still noticed promptly.
                // SAFETY: poll over a slice we own.
                let n = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, 10) };
                if n <= 0 {
                    continue;
                }
                let mut raised = false;
                for (i, p) in pfds.iter().enumerate() {
                    if p.revents & libc::POLLIN == 0 {
                        continue;
                    }
                    let mut buf: u64 = 0;
                    // Drain the counter; the count itself does not matter, an
                    // edge does.
                    // SAFETY: reading the 8-byte counter an eventfd provides.
                    unsafe {
                        libc::read(p.fd, &mut buf as *mut u64 as *mut libc::c_void, 8);
                    }
                    gsi.raise(fds[i].1);
                    raised = true;
                }
                if raised {
                    // SAFETY: signalling a thread in our own process.
                    unsafe {
                        libc::syscall(
                            libc::SYS_tgkill,
                            pid,
                            tid,
                            crate::vcpu::KICK_SIGNAL as i64,
                        );
                    }
                }
            }
        });
    }

    /// `KVM_RUN`.
    ///
    /// `Hlt` is handled the way real KVM does -- the vCPU parks rather than
    /// telling the VMM -- because Firecracker treats a `Hlt` exit as a fatal
    /// error. A parked vCPU wakes when an interrupt becomes pending, so the
    /// caller's timer thread is what un-parks it.
    pub fn run(&mut self) -> Result<VcpuExit<'_>, KvmError> {
        self.sync_memory()?;
        self.start_tick_thread();
        self.start_irqfd_poller();

        // Apply the answer to a preceding `IoIn` / `MmioRead`. Without this the
        // guest re-reads whatever it had before -- and a kernel polling the
        // UART's line-status register for "transmitter empty" simply spins
        // forever, printing nothing.
        if std::mem::take(&mut self.completion_pending) {
            self.complete_io();
        }

        loop {
            if self.immediate_exit.swap(false, Ordering::SeqCst) {
                return Ok(VcpuExit::Unknown);
            }

            // Move the clock on every pass, not just on the kick: while the
            // guest is parked on `hlt` it is not executing, so no signal can
            // land, and the tick that is supposed to wake it would never fire.
            self.vcpu.advance_clock(crate::vcpu::now_ns());

            if self.halted {
                // Parked. Only a deliverable interrupt resumes the guest.
                //
                // Real KVM never hands the VMM an exit for an idle vCPU, and
                // `Unknown` is fatal to Firecracker ("Unexpected kvm exit
                // received") -- which killed the VM the moment the guest
                // reached its idle loop, the very last thing a successful boot
                // does before running `/init`.
                //
                // `EAGAIN` is the honest answer and the one the VMM already
                // understands: Firecracker maps it to `VcpuEmulation::Handled`
                // and simply calls again, which is what a VMM does when
                // `KVM_RUN` is interrupted with nothing to report.
                if !self.vcpu.irq_enabled() || self.irq.highest().is_none() {
                    // Don't spin the VMM's loop at full tilt for an idle guest.
                    std::thread::sleep(std::time::Duration::from_micros(200));
                    return Err(KvmError::Io(io::Error::from_raw_os_error(libc::EAGAIN)));
                }
                self.halted = false;
            }

            let exit = self.vcpu.run();
            match exit {
                Exit::Hlt => {
                    if !self.halted && std::env::var_os("KVMU_STATS").is_some_and(|v| !v.is_empty())
                    {
                        eprint!("{}", self.vcpu.stats());
                    }
                    // Park rather than surfacing an exit Firecracker treats as
                    // an error. The wait itself is handled at the top of the
                    // loop, which is also where the clock is advanced.
                    self.halted = true;
                    continue;
                }
                Exit::Io { dir, port, size, value } => {
                    self.io_len = size as usize;
                    self.io_data = (value as u64).to_le_bytes();
                    if dir == IoDir::In {
                        self.completion_pending = true;
                        return Ok(VcpuExit::IoIn(port, &mut self.io_data[..size as usize]));
                    }
                    // An armed ioeventfd retires the write here; the device
                    // thread wakes and the guest never leaves kvmu.
                    if self.ioeventfd_hit(port as u64, true, value as u64) {
                        continue;
                    }
                    return Ok(VcpuExit::IoOut(port, &self.io_data[..size as usize]));
                }
                Exit::Mmio { gpa, size, write, value } => {
                    self.io_len = size as usize;
                    self.io_data = value.to_le_bytes();
                    if write {
                        if self.ioeventfd_hit(gpa, false, value) {
                            continue;
                        }
                        return Ok(VcpuExit::MmioWrite(gpa, &self.io_data[..size as usize]));
                    }
                    self.completion_pending = true;
                    return Ok(VcpuExit::MmioRead(gpa, &mut self.io_data[..size as usize]));
                }
                Exit::Shutdown => return Ok(VcpuExit::Shutdown),
                Exit::Interrupted => return Ok(VcpuExit::Unknown),
                Exit::PageFault { gva, error_code } => {
                    return Ok(VcpuExit::FailEntry(gva, error_code))
                }
                Exit::Fault { addr, .. } => return Ok(VcpuExit::FailEntry(addr, 0)),
                Exit::UnknownInstruction { rip, .. } => {
                    return Ok(VcpuExit::FailEntry(rip, 0))
                }
                Exit::Syscall { .. } => return Ok(VcpuExit::InternalError),
            }
        }
    }

    /// Apply the value the VMM wrote into the slice from an `IoIn` or
    /// `MmioRead` exit. `kvm-ioctls` callers do this by writing the slice; we
    /// need it applied before the next entry.
    pub fn complete_io(&mut self) {
        let mut v = [0u8; 8];
        v[..self.io_len].copy_from_slice(&self.io_data[..self.io_len]);
        let value = u64::from_le_bytes(v);
        self.vcpu.complete_io_in(value as u32);
        self.vcpu.complete_mmio_read(value);
    }

    /// Writable view of the I/O data buffer, for tests and for a VMM that keeps
    /// the exit's slice rather than writing through it.
    pub fn io_data_mut(&mut self) -> &mut [u8] {
        let n = self.io_len;
        &mut self.io_data[..n]
    }
}

/// Take ownership of a guest RAM region by re-backing it with a `memfd`.
///
/// The VMM hands us only a host address. To shadow the memory we need a
/// descriptor we can `mmap` a second time, so we create a `memfd`, copy in
/// whatever is already there, and map it `MAP_FIXED` over the VMM's own range.
/// The VMM's pointers keep working and see the same bytes; we gain the ability
/// to alias each frame at its guest virtual address.
///
/// Copying first is not optional: a VMM is free to populate guest memory before
/// registering it, and silently zeroing a loaded kernel would be a very hard bug
/// to find.
///
/// # Safety
/// `addr..addr+size` must be a live mapping owned by this process.
unsafe fn adopt_region(addr: u64, size: u64) -> io::Result<RawFd> {
    let fd = libc::memfd_create(GUEST_RAM_MEMFD.as_ptr(), libc::MFD_CLOEXEC);
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let close_on_err = |e: io::Error| {
        libc::close(fd);
        e
    };
    if libc::ftruncate(fd, size as libc::off_t) != 0 {
        return Err(close_on_err(io::Error::last_os_error()));
    }

    // Stage the existing contents into the memfd through a temporary mapping.
    let tmp = libc::mmap(
        std::ptr::null_mut(),
        size as usize,
        libc::PROT_READ | libc::PROT_WRITE,
        libc::MAP_SHARED,
        fd,
        0,
    );
    if tmp == libc::MAP_FAILED {
        return Err(close_on_err(io::Error::last_os_error()));
    }
    // Copy only the pages the VMM has actually touched.
    //
    // A blind `copy_nonoverlapping` over the whole region materialises all of
    // guest RAM at startup -- twice, because reading the anonymous source faults
    // it in as well. That was 1GB of RSS against real KVM's 65MB. `mincore`
    // reports which pages are resident, and a page the VMM has never written is
    // zero, which the freshly `ftruncate`d memfd already is.
    let pages = (size as usize).div_ceil(0x1000);
    let mut resident = vec![0u8; pages];
    if libc::mincore(addr as *mut libc::c_void, size as usize, resident.as_mut_ptr()) == 0 {
        let mut i = 0usize;
        while i < pages {
            if resident[i] & 1 == 0 {
                i += 1;
                continue;
            }
            // Copy maximal runs rather than page at a time.
            let start = i;
            while i < pages && resident[i] & 1 != 0 {
                i += 1;
            }
            let off = start * 0x1000;
            let len = ((i - start) * 0x1000).min(size as usize - off);
            std::ptr::copy_nonoverlapping(
                (addr as *const u8).add(off),
                (tmp as *mut u8).add(off),
                len,
            );
        }
    } else {
        // mincore is advisory; if it fails, fall back to copying everything.
        std::ptr::copy_nonoverlapping(addr as *const u8, tmp as *mut u8, size as usize);
    }
    libc::munmap(tmp, size as usize);

    // Swap the VMM's mapping for ours, at the same address.
    let p = libc::mmap(
        addr as *mut libc::c_void,
        size as usize,
        libc::PROT_READ | libc::PROT_WRITE,
        libc::MAP_SHARED | libc::MAP_FIXED,
        fd,
        0,
    );
    if p == libc::MAP_FAILED {
        return Err(close_on_err(io::Error::last_os_error()));
    }
    Ok(fd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_capability_firecracker_requires_is_reported() {
        let kvm = Kvm::new().unwrap();
        assert_eq!(kvm.get_api_version(), KVM_API_VERSION, "must match exactly");
        for cap in cap::REQUIRED {
            assert!(
                kvm.check_extension_raw(cap as u64) > 0,
                "capability {cap:#x} is required and would abort boot"
            );
        }
        // Anything we do not actually implement must report unsupported rather
        // than being claimed and then failing later.
        assert_eq!(kvm.check_extension_raw(0xdead), 0);
    }

    /// Plain anonymous memory, which is what an unmodified VMM allocates.
    fn anon_ram(size: usize) -> u64 {
        // SAFETY: a fresh private anonymous mapping.
        unsafe {
            let p = libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert!(p != libc::MAP_FAILED);
            p as u64
        }
    }

    #[test]
    fn anonymous_vmm_memory_is_adopted_without_the_vmm_knowing() {
        const SIZE: usize = 2 << 20;
        let hva = anon_ram(SIZE);
        // The VMM populates guest RAM *before* registering it, as it is entitled
        // to. Adoption must not lose that.
        let pattern: u64 = 0xfeed_face_1234_5678;
        // SAFETY: our own live mapping.
        unsafe {
            std::ptr::write_volatile(hva as *mut u64, pattern);
            std::ptr::write_volatile((hva + SIZE as u64 - 8) as *mut u64, !pattern);
        }

        let kvm = Kvm::new().unwrap();
        let vm = kvm.create_vm().unwrap();
        unsafe {
            vm.set_user_memory_region(MemoryRegion {
                slot: 0,
                flags: 0,
                guest_phys_addr: 0,
                memory_size: SIZE as u64,
                userspace_addr: hva,
            })
        }
        .expect("ordinary anonymous VMM memory must be accepted");

        // The VMM's address still works and still holds its data.
        // SAFETY: the mapping was replaced in place, so the address is live.
        unsafe {
            assert_eq!(
                std::ptr::read_volatile(hva as *const u64),
                pattern,
                "adoption must preserve memory the VMM had already written"
            );
            assert_eq!(std::ptr::read_volatile((hva + SIZE as u64 - 8) as *const u64), !pattern);
        }

        // And we now hold a descriptor the shadow MMU can alias.
        let inner = vm.inner.lock().unwrap();
        assert_eq!(inner.backings.len(), 1);
        let fd = inner.backings[0].2;
        assert!(fd >= 0, "a real memfd must have been created");
        drop(inner);
        unsafe { libc::munmap(hva as *mut libc::c_void, SIZE) };
    }

    #[test]
    fn an_adopted_region_can_actually_be_aliased() {
        const SIZE: usize = 1 << 20;
        let hva = anon_ram(SIZE);
        let kvm = Kvm::new().unwrap();
        let vm = kvm.create_vm().unwrap();
        unsafe {
            vm.set_user_memory_region(MemoryRegion {
                slot: 0,
                flags: 0,
                guest_phys_addr: 0,
                memory_size: SIZE as u64,
                userspace_addr: hva,
            })
        }
        .unwrap();
        let fd = vm.inner.lock().unwrap().backings[0].2;

        // Map the same frame a second time -- the whole point of adoption.
        // SAFETY: fd is a live memfd of at least SIZE bytes.
        let alias = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                SIZE,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        assert!(alias != libc::MAP_FAILED, "the adopted region must be mappable again");

        // SAFETY: both mappings are live and refer to the same memfd pages.
        unsafe {
            std::ptr::write_volatile(hva as *mut u64, 0xa5a5_a5a5);
            assert_eq!(
                std::ptr::read_volatile(alias as *const u64),
                0xa5a5_a5a5,
                "a write through the VMM's address must be visible through the alias"
            );
            libc::munmap(alias, SIZE);
            libc::munmap(hva as *mut libc::c_void, SIZE);
        }
    }

    #[test]
    fn zero_sized_region_deletes_the_slot() {
        let hva = anon_ram(1 << 20);
        let kvm = Kvm::new().unwrap();
        let vm = kvm.create_vm().unwrap();
        let mut r = MemoryRegion {
            slot: 0,
            flags: 0,
            guest_phys_addr: 0,
            memory_size: 1 << 20,
            userspace_addr: hva,
        };
        unsafe { vm.set_user_memory_region(r).unwrap() };
        assert_eq!(vm.inner.lock().unwrap().slots.len(), 1);

        r.memory_size = 0;
        unsafe { vm.set_user_memory_region(r).unwrap() };
        assert_eq!(vm.inner.lock().unwrap().slots.len(), 0, "size 0 deletes");
        unsafe { libc::munmap(hva as *mut libc::c_void, 1 << 20) };
    }

    #[test]
    fn irqfd_and_ioeventfd_registration_is_recorded() {
        let kvm = Kvm::new().unwrap();
        let vm = kvm.create_vm().unwrap();
        vm.register_irqfd(7, 5).unwrap();
        vm.register_ioevent(9, 0xd000_0000, Some(0), false).unwrap();
        assert_eq!(vm.irqfds(), vec![(7, 5)]);
        assert_eq!(vm.inner.lock().unwrap().ioeventfds.len(), 1);
    }
}

impl Drop for VcpuFd {
    fn drop(&mut self) {
        for stop in [self.tick_stop.take(), self.irqfd_poller.take()].into_iter().flatten() {
            stop.store(true, Ordering::Relaxed);
        }
    }
}
