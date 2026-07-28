//! Shadow MMU: guest paging projected onto host paging with `mmap`.
//!
//! # Why this can be so simple
//!
//! The guest kernel was relocated below 2^47 (see `kernel/lowhalf.sh`), so every
//! address the guest can name is an address *host userspace can also map*. That
//! lets us shadow with the identity relation **GVA == HVA**: guest page `V`
//! backed by guest frame `P` becomes a host mapping of the guest RAM file at
//! host virtual address `V`, offset `P`.
//!
//! Guest code then dereferences its own pointers natively and the host MMU
//! resolves them at full speed. There is no address translation in software on
//! the hot path -- only on a miss, which arrives as `SIGSEGV`.
//!
//! ```text
//!   guest CR3 ──walk──> GPA ──backing──> (memfd, offset)
//!                                              │
//!                              mmap(GVA, 4K, prot, MAP_FIXED|MAP_SHARED, fd, off)
//!                                              ▼
//!                                   host PTE for GVA == guest PTE for GVA
//! ```
//!
//! # Invalidation needs no bookkeeping
//!
//! We deliberately track nothing about which pages are currently shadowed:
//!
//! * `invlpg V`  -> map `PROT_NONE` over that one page
//! * `mov %cr3`  -> map `PROT_NONE` over the whole window, one syscall
//!
//! Both are idempotent, so they are correct whether or not the page was mapped.
//! That matters for more than elegance: **the fill path runs inside a signal
//! handler**, where allocating from the host heap risks deadlocking against a
//! `malloc` lock held by another thread. With no bookkeeping there is nothing to
//! allocate, and the fault path is a page-table walk plus one `mmap`.
//!
//! # Requirement on guest RAM
//!
//! Shadowing re-maps guest RAM at a second address, so the VMM's guest memory
//! must be **file-backed and shared** (a `memfd`); private anonymous memory
//! cannot be aliased. [`Shadow::add_backing`] records the `(fd, offset)` for
//! each guest-physical range.

use crate::mem::GuestMemory;
use std::os::unix::io::RawFd;

/// x86-64 page-fault error-code bits, as pushed on the guest stack.
pub mod pf {
    /// The fault was a protection violation rather than a non-present page.
    pub const PRESENT: u32 = 1 << 0;
    pub const WRITE: u32 = 1 << 1;
    pub const USER: u32 = 1 << 2;
    pub const RSVD: u32 = 1 << 3;
    /// Instruction fetch (only set when EFER.NXE is on).
    pub const FETCH: u32 = 1 << 4;
}

// Paging-structure entry bits.
const PTE_P: u64 = 1 << 0;
const PTE_RW: u64 = 1 << 1;
const PTE_US: u64 = 1 << 2;
const PTE_A: u64 = 1 << 5;
const PTE_D: u64 = 1 << 6;
const PTE_PS: u64 = 1 << 7;
const PTE_NX: u64 = 1 << 63;

/// Physical-address field of a paging-structure entry (bits 51:12).
const PTE_ADDR: u64 = 0x000f_ffff_ffff_f000;

// Control-register bits we honour during a walk.
const CR0_WP: u64 = 1 << 16;
const CR4_SMEP: u64 = 1 << 20;
const CR4_SMAP: u64 = 1 << 21;
const EFER_NXE: u64 = 1 << 11;

/// The kind of access being translated. Mirrors what the hardware knows when it
/// raises a page fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Access {
    pub write: bool,
    /// CPL == 3.
    pub user: bool,
    pub fetch: bool,
}

impl Access {
    pub const READ: Access = Access { write: false, user: false, fetch: false };
    pub const WRITE: Access = Access { write: true, user: false, fetch: false };
    pub const FETCH: Access = Access { write: false, user: false, fetch: true };

    pub fn user(self) -> Access {
        Access { user: true, ..self }
    }
}

/// A successful translation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Walk {
    pub gpa: u64,
    /// Size of the page that produced this translation: 4K, 2M or 1G.
    pub page_size: u64,
    /// Effective permissions, i.e. the AND (or OR, for NX) across all levels.
    pub writable: bool,
    pub user: bool,
    pub nx: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WalkError {
    /// Raise #PF with this error code and CR2 = the faulting address.
    #[error("page fault, error code {0:#x}")]
    PageFault(u32),
    /// A non-canonical address is #GP(0), not #PF -- the hardware checks this
    /// before it ever consults a paging structure.
    #[error("non-canonical address {0:#x}")]
    NonCanonical(u64),
    /// A paging structure itself lives outside guest RAM. On real hardware the
    /// read would return garbage; surfacing it is more useful than inventing a
    /// value.
    #[error("paging structure at {0:#x} is not in guest RAM")]
    BadTable(u64),
}

/// The host's `vm.mmap_min_addr`, i.e. the lowest address userspace may map.
///
/// Read live rather than cached: it is a sysctl, `sysctl -w` does not survive a
/// reboot, and a wrong answer here would mislabel an unrelated `EPERM`.
fn host_mmap_min_addr() -> u64 {
    std::fs::read_to_string("/proc/sys/vm/mmap_min_addr")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

/// Sign-extension check for 48-bit linear addresses.
fn canonical(gva: u64) -> bool {
    let top = gva >> 47;
    top == 0 || top == 0x1_ffff
}

/// Walk the guest's 4-level page tables and check `acc` against them.
///
/// Accessed/Dirty bits are set as a side effect, as the hardware would, because
/// the guest kernel's reclaim relies on them. They are set with atomic
/// read-modify-writes so a concurrent vCPU cannot lose an update.
pub fn translate(
    gm: &GuestMemory,
    cr0: u64,
    cr3: u64,
    cr4: u64,
    efer: u64,
    gva: u64,
    acc: Access,
) -> Result<Walk, WalkError> {
    if !canonical(gva) {
        return Err(WalkError::NonCanonical(gva));
    }
    let nxe = efer & EFER_NXE != 0;

    // Permissions accumulate down the hierarchy: a page is writable only if
    // every level says so, and is NX if *any* level says so.
    let mut writable = true;
    let mut user = true;
    let mut nx = false;

    let mut table = cr3 & PTE_ADDR;
    let mut level = 4;

    // `leaf_ea` is the guest-physical address of the entry that terminated the
    // walk, kept so A/D can be updated after the permission checks.
    let (gpa, page_size, leaf_ea) = loop {
        let shift = 12 + 9 * (level - 1);
        let index = (gva >> shift) & 0x1ff;
        let ea = table + index * 8;

        let e = gm.read_int(ea, 8).map_err(|_| WalkError::BadTable(ea))?;

        if e & PTE_P == 0 {
            return Err(WalkError::PageFault(fault_code(acc, false, false, nxe)));
        }
        // NX is only a reserved bit when the CPU is not honouring it.
        if !nxe && e & PTE_NX != 0 {
            return Err(WalkError::PageFault(fault_code(acc, true, true, nxe)));
        }

        writable &= e & PTE_RW != 0;
        user &= e & PTE_US != 0;
        nx |= e & PTE_NX != 0;

        // A large page terminates the walk early. PS is meaningless at level 4
        // and at level 1 the entry is always a leaf.
        let leaf = level == 1 || (level <= 3 && e & PTE_PS != 0);
        if leaf {
            let page_size = 1u64 << shift;
            let base = e & PTE_ADDR & !(page_size - 1);
            break (base + (gva & (page_size - 1)), page_size, ea);
        }

        set_accessed(gm, ea, e);
        table = e & PTE_ADDR;
        level -= 1;
    };

    // Permission checks, in the order the hardware applies them.
    let mut denied = false;
    if acc.user && !user {
        denied = true;
    }
    if acc.write && !writable {
        // CR0.WP=0 lets supervisor writes ignore the read-only bit; that is how
        // the kernel patches its own read-only text.
        if acc.user || cr0 & CR0_WP != 0 {
            denied = true;
        }
    }
    if acc.fetch && nx && nxe {
        denied = true;
    }
    // SMEP/SMAP: a supervisor access to a user page.
    if !acc.user && user {
        if acc.fetch && cr4 & CR4_SMEP != 0 {
            denied = true;
        }
        // SMAP's RFLAGS.AC override is applied by the caller, which is the only
        // place that knows the guest's flags; treat AC as clear here.
        if !acc.fetch && cr4 & CR4_SMAP != 0 {
            denied = true;
        }
    }
    if denied {
        return Err(WalkError::PageFault(fault_code(acc, true, false, nxe)));
    }

    // Only now that the access is permitted may the leaf's A/D be updated.
    // Hardware sets A on the *upper* levels during the descent regardless of the
    // outcome, which is what the `set_accessed` calls above do.
    if let Ok(e) = gm.read_int(leaf_ea, 8) {
        let want = PTE_A | if acc.write { PTE_D } else { 0 };
        if e & want != want {
            let _ = gm.atomic_rmw(leaf_ea, 8, |v| v | want);
        }
    }

    Ok(Walk { gpa, page_size, writable, user, nx })
}

fn set_accessed(gm: &GuestMemory, ea: u64, e: u64) {
    if e & PTE_A == 0 {
        let _ = gm.atomic_rmw(ea, 8, |v| v | PTE_A);
    }
}

fn fault_code(acc: Access, present: bool, rsvd: bool, nxe: bool) -> u32 {
    let mut c = 0;
    if present {
        c |= pf::PRESENT;
    }
    if acc.write {
        c |= pf::WRITE;
    }
    if acc.user {
        c |= pf::USER;
    }
    if rsvd {
        c |= pf::RSVD;
    }
    if acc.fetch && nxe {
        c |= pf::FETCH;
    }
    c
}

/// A guest-physical range and the file that backs it.
#[derive(Debug, Clone, Copy)]
struct Backing {
    guest_phys_addr: u64,
    memory_size: u64,
    fd: RawFd,
    /// File offset corresponding to `guest_phys_addr`.
    offset: u64,
}

/// The host address-space window in which guest pages are shadowed, plus the
/// guest RAM backings needed to fill it.
///
/// The window is reserved up front as one `PROT_NONE` mapping so the host
/// allocator can never hand out an address the guest believes it owns.
#[derive(Debug)]
pub struct Shadow {
    base: u64,
    len: u64,
    backings: Vec<Backing>,
    /// The guest's user address range, `[start, end)`.
    ///
    /// Everything outside it is kernel: in the low-half layout that is text and
    /// modules *below* the user band, and the direct map, vmalloc and vmemmap
    /// *above* it. Linux shares those across every address space -- which is why
    /// it marks them global and why a CR3 write does not flush them on real
    /// hardware either.
    user: (u64, u64),
}

impl Shadow {
    /// Reserve `[base, base+len)` of host address space for guest use.
    pub fn reserve(base: u64, len: u64) -> std::io::Result<Self> {
        // SAFETY: MAP_FIXED_NOREPLACE fails rather than clobbering anything the
        // host process already mapped.
        let p = unsafe {
            libc::mmap(
                base as *mut libc::c_void,
                len as usize,
                libc::PROT_NONE,
                libc::MAP_PRIVATE
                    | libc::MAP_ANONYMOUS
                    | libc::MAP_NORESERVE
                    | libc::MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
        };
        if p == libc::MAP_FAILED {
            let e = std::io::Error::last_os_error();
            // EPERM on a low base is almost always the host's mmap floor, and
            // the bare errno is close to undiagnosable by the time it has been
            // mapped to a VMM error several layers up. Name the cause.
            if e.raw_os_error() == Some(libc::EPERM) && base < host_mmap_min_addr() {
                return Err(std::io::Error::other(format!(
                    "cannot reserve the shadow window at {base:#x}: the host's \
                     vm.mmap_min_addr is {}. A guest starts identity-mapped, so \
                     its first addresses are below that floor. Fix with: \
                     sudo sysctl -w vm.mmap_min_addr=4096",
                    host_mmap_min_addr()
                )));
            }
            return Err(e);
        }
        if p as u64 != base {
            // SAFETY: the kernel just returned this mapping to us.
            unsafe { libc::munmap(p, len as usize) };
            return Err(std::io::Error::other("shadow window moved from requested base"));
        }
        Ok(Self { base, len, backings: Vec::new(), user: (0, u64::MAX) })
    }

    pub fn base(&self) -> u64 {
        self.base
    }
    pub fn len(&self) -> u64 {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn contains(&self, gva: u64) -> bool {
        gva >= self.base && gva - self.base < self.len
    }

    /// Forget every backing, so the set can be rebuilt when the VMM changes its
    /// memory map. Any shadow mappings already installed are dropped too, since
    /// they may now name frames that no longer belong to the guest.
    pub fn clear_backings(&mut self) {
        self.backings.clear();
        self.flush_all();
    }

    /// Record which file backs a guest-physical range. Must be called for every
    /// RAM slot before any fault against it can be filled.
    pub fn add_backing(&mut self, guest_phys_addr: u64, memory_size: u64, fd: RawFd, offset: u64) {
        self.backings.push(Backing { guest_phys_addr, memory_size, fd, offset });
    }

    #[inline]
    fn backing_for(&self, gpa: u64, len: u64) -> Option<(RawFd, u64)> {
        self.backings.iter().find_map(|b| {
            let off = gpa.checked_sub(b.guest_phys_addr)?;
            // The whole page must lie in one backing, or the shadow mapping
            // would silently expose the wrong frames past the boundary.
            (off + len <= b.memory_size).then_some((b.fd, b.offset + off))
        })
    }

    /// Install a shadow mapping for the page `w` describes.
    ///
    /// The mapping covers the whole guest page, so a 2MB guest page costs one
    /// `mmap` instead of 512 -- which is most of the direct map.
    ///
    /// Signal-handler safe: no allocation, one syscall.
    pub fn fill(&self, gva: u64, w: &Walk) -> std::io::Result<()> {
        let mut size = w.page_size;
        let mut va = gva & !(size - 1);
        let mut gpa = w.gpa & !(size - 1);

        // A large page whose span leaves the window degrades to a 4K fill.
        // This is always safe -- the shadow is a cache of the guest's own
        // tables, so finer granularity is never wrong, only slower.
        //
        // It is also not hypothetical: Firecracker identity-maps the first
        // gigabyte with 2MB pages, so the very first guest stack write (at
        // 0x8fe8) asks to map [0, 2MB) -- and the window deliberately starts
        // above page zero, so that a guest null dereference still faults.
        if !self.contains(va) || !self.contains(va + size - 1) {
            size = 0x1000;
            va = gva & !(size - 1);
            gpa = w.gpa & !(size - 1);
        }
        if !self.contains(va) || !self.contains(va + size - 1) {
            return Err(std::io::Error::other("guest VA outside the shadow window"));
        }
        let (fd, off) = self
            .backing_for(gpa, size)
            .ok_or_else(|| std::io::Error::other("no file backing for guest frame"))?;

        let mut prot = libc::PROT_READ;
        if w.writable {
            prot |= libc::PROT_WRITE;
        }
        if !w.nx {
            prot |= libc::PROT_EXEC;
        }

        // SAFETY: `va` is page-aligned, inside the window we reserved, and
        // MAP_FIXED over our own reservation. `off` was bounds-checked against
        // the backing's length.
        let p = unsafe {
            libc::mmap(
                va as *mut libc::c_void,
                size as usize,
                prot,
                libc::MAP_SHARED | libc::MAP_FIXED,
                fd,
                off as libc::off_t,
            )
        };
        if p == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Drop the shadow for one guest page (`invlpg`).
    ///
    /// Idempotent, because we keep no record of what is mapped.
    pub fn invlpg(&self, gva: u64) {
        let va = gva & !0xfff;
        if self.contains(va) {
            self.blank(va, 0x1000);
        }
    }

    /// Drop every shadow mapping (`mov %cr3`, or a TLB flush via CR4.PGE).
    ///
    /// One syscall regardless of how much was mapped.
    pub fn flush_all(&self) {
        self.blank(self.base, self.len);
    }

    /// Drop only the guest's *user* mappings, which is what a CR3 write really
    /// invalidates.
    ///
    /// `flush_all` on every CR3 write was costing 200k redundant faults per
    /// boot: it threw away kernel text, the direct map, vmalloc and vmemmap as
    /// well, all of which are identical in every address space, so the guest
    /// re-faulted its way back to the same mappings after each context switch.
    /// User mappings genuinely do differ per process and must go.
    pub fn flush_user(&self) {
        let (start, end) = self.user;
        let lo = start.max(self.base);
        let hi = end.min(self.base + self.len);
        if hi > lo {
            self.blank(lo, hi - lo);
        }
    }

    /// Set the guest's user address range. Outside it, mappings survive a CR3
    /// write.
    pub fn set_user_range(&mut self, start: u64, end: u64) {
        self.user = (start, end);
    }

    /// Replace a range with the reserved `PROT_NONE` state.
    fn blank(&self, va: u64, len: u64) {
        // SAFETY: inside our own reservation; MAP_FIXED replaces whatever is
        // there with a fresh anonymous PROT_NONE mapping, which is exactly the
        // "reserved but unmapped" state the window starts in.
        unsafe {
            libc::mmap(
                va as *mut libc::c_void,
                len as usize,
                libc::PROT_NONE,
                libc::MAP_PRIVATE
                    | libc::MAP_ANONYMOUS
                    | libc::MAP_NORESERVE
                    | libc::MAP_FIXED,
                -1,
                0,
            );
        }
    }
}

impl Drop for Shadow {
    fn drop(&mut self) {
        // SAFETY: we own the whole window.
        unsafe { libc::munmap(self.base as *mut libc::c_void, self.len as usize) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::MemSlot;

    const RAM_SIZE: u64 = 8 << 20;

    /// Guest RAM in a memfd, so the shadow can alias it at a second address.
    struct Ram {
        fd: RawFd,
        host: u64,
        gm: GuestMemory,
    }

    impl Ram {
        fn new() -> Ram {
            // SAFETY: standard memfd_create/ftruncate/mmap sequence, each
            // result checked before use.
            unsafe {
                let fd = libc::memfd_create(b"kvmu-test\0".as_ptr() as *const _, 0);
                assert!(fd >= 0, "memfd_create: {}", std::io::Error::last_os_error());
                assert_eq!(libc::ftruncate(fd, RAM_SIZE as libc::off_t), 0);
                let host = libc::mmap(
                    std::ptr::null_mut(),
                    RAM_SIZE as usize,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    fd,
                    0,
                );
                assert!(host != libc::MAP_FAILED);
                let mut gm = GuestMemory::new();
                gm.set_slot(MemSlot {
                    slot: 0,
                    flags: 0,
                    guest_phys_addr: 0,
                    memory_size: RAM_SIZE,
                    userspace_addr: host as u64,
                })
                .unwrap();
                Ram { fd, host: host as u64, gm }
            }
        }
    }

    impl Drop for Ram {
        fn drop(&mut self) {
            // SAFETY: both were created in `new` and are still live.
            unsafe {
                libc::munmap(self.host as *mut libc::c_void, RAM_SIZE as usize);
                libc::close(self.fd);
            }
        }
    }

    // A tiny page-table builder. Tables are placed at fixed guest frames so the
    // tests can reason about exact addresses.
    const PML4: u64 = 0x1000;
    const PDPT: u64 = 0x2000;
    const PD: u64 = 0x3000;
    const PT: u64 = 0x4000;
    const DATA: u64 = 0x10000;

    const P_RW_US: u64 = PTE_P | PTE_RW | PTE_US;

    /// Build a 4-level hierarchy mapping `gva` -> `DATA` with `leaf_flags`.
    fn map_4k(ram: &Ram, gva: u64, leaf_flags: u64) {
        let gm = &ram.gm;
        gm.write_int(PML4 + ((gva >> 39) & 0x1ff) * 8, 8, PDPT | P_RW_US).unwrap();
        gm.write_int(PDPT + ((gva >> 30) & 0x1ff) * 8, 8, PD | P_RW_US).unwrap();
        gm.write_int(PD + ((gva >> 21) & 0x1ff) * 8, 8, PT | P_RW_US).unwrap();
        gm.write_int(PT + ((gva >> 12) & 0x1ff) * 8, 8, DATA | leaf_flags).unwrap();
    }

    fn tr(ram: &Ram, gva: u64, acc: Access) -> Result<Walk, WalkError> {
        translate(&ram.gm, CR0_WP, PML4, 0, EFER_NXE, gva, acc)
    }

    #[test]
    fn walks_a_four_level_translation() {
        let ram = Ram::new();
        let gva = 0x4000_0abc;
        map_4k(&ram, gva, PTE_P | PTE_RW);

        let w = tr(&ram, gva, Access::READ).unwrap();
        assert_eq!(w.gpa, DATA + 0xabc, "offset within the page must be preserved");
        assert_eq!(w.page_size, 0x1000);
        assert!(w.writable && !w.user && !w.nx);
    }

    #[test]
    fn honours_large_pages() {
        let ram = Ram::new();
        let gm = &ram.gm;
        // 2MB page at PD level.
        let gva2m = 0x8020_0000 | 0x1234;
        gm.write_int(PML4 + ((gva2m >> 39) & 0x1ff) * 8, 8, PDPT | P_RW_US).unwrap();
        gm.write_int(PDPT + ((gva2m >> 30) & 0x1ff) * 8, 8, PD | P_RW_US).unwrap();
        gm.write_int(PD + ((gva2m >> 21) & 0x1ff) * 8, 8, 0x20_0000 | PTE_P | PTE_RW | PTE_PS)
            .unwrap();
        let w = tr(&ram, gva2m, Access::READ).unwrap();
        assert_eq!(w.page_size, 0x20_0000);
        assert_eq!(w.gpa, 0x20_0000 + 0x1234);

        // 1GB page at PDPT level, in a different PML4 slot.
        let gva1g = (1u64 << 39) | 0x4000_5678;
        gm.write_int(PML4 + ((gva1g >> 39) & 0x1ff) * 8, 8, PDPT | P_RW_US).unwrap();
        gm.write_int(PDPT + ((gva1g >> 30) & 0x1ff) * 8, 8, 0x4000_0000 | PTE_P | PTE_RW | PTE_PS)
            .unwrap();
        let w = tr(&ram, gva1g, Access::READ).unwrap();
        assert_eq!(w.page_size, 1 << 30);
        // Offset within the 1GB page is the low 30 bits of the GVA.
        assert_eq!(w.gpa, 0x4000_0000 + 0x5678);
    }

    #[test]
    fn missing_page_reports_a_not_present_fault() {
        let ram = Ram::new();
        let gva = 0x4000_0000;
        map_4k(&ram, gva, PTE_P | PTE_RW);

        // A neighbouring page in the same PT has no entry at all.
        let err = tr(&ram, gva + 0x1000, Access::READ).unwrap_err();
        // Not-present faults must NOT set the P bit -- the guest distinguishes
        // "demand fault" from "protection violation" on exactly that bit.
        assert_eq!(err, WalkError::PageFault(0));

        let err = tr(&ram, gva + 0x1000, Access::WRITE.user()).unwrap_err();
        assert_eq!(err, WalkError::PageFault(pf::WRITE | pf::USER));
    }

    #[test]
    fn write_to_read_only_page_depends_on_cr0_wp() {
        let ram = Ram::new();
        let gva = 0x4000_0000;
        map_4k(&ram, gva, PTE_P); // present, not writable

        let err = tr(&ram, gva, Access::WRITE).unwrap_err();
        assert_eq!(err, WalkError::PageFault(pf::PRESENT | pf::WRITE));

        // With CR0.WP clear a supervisor write is allowed through -- this is how
        // the guest kernel writes to its own read-only text.
        let w = translate(&ram.gm, 0, PML4, 0, EFER_NXE, gva, Access::WRITE).unwrap();
        assert!(!w.writable, "the PTE is still read-only; only the check is bypassed");

        // A *user* write is denied regardless of WP.
        assert!(translate(&ram.gm, 0, PML4, 0, EFER_NXE, gva, Access::WRITE.user()).is_err());
    }

    #[test]
    fn user_access_to_supervisor_page_faults() {
        let ram = Ram::new();
        let gva = 0x4000_0000;
        map_4k(&ram, gva, PTE_P | PTE_RW); // no US bit

        assert!(tr(&ram, gva, Access::READ).is_ok(), "supervisor access is fine");
        let err = tr(&ram, gva, Access::READ.user()).unwrap_err();
        assert_eq!(err, WalkError::PageFault(pf::PRESENT | pf::USER));
    }

    #[test]
    fn permissions_are_the_intersection_across_levels() {
        let ram = Ram::new();
        let gm = &ram.gm;
        let gva = 0x4000_0000;
        // Leaf says writable+user, but the PD entry is read-only and supervisor.
        gm.write_int(PML4 + ((gva >> 39) & 0x1ff) * 8, 8, PDPT | P_RW_US).unwrap();
        gm.write_int(PDPT + ((gva >> 30) & 0x1ff) * 8, 8, PD | P_RW_US).unwrap();
        gm.write_int(PD + ((gva >> 21) & 0x1ff) * 8, 8, PT | PTE_P).unwrap();
        gm.write_int(PT + ((gva >> 12) & 0x1ff) * 8, 8, DATA | P_RW_US).unwrap();

        let w = tr(&ram, gva, Access::READ).unwrap();
        assert!(!w.writable, "an upper level cleared RW");
        assert!(!w.user, "an upper level cleared US");
    }

    #[test]
    fn nx_blocks_fetch_only_when_nxe_is_on() {
        let ram = Ram::new();
        let gva = 0x4000_0000;
        map_4k(&ram, gva, PTE_P | PTE_RW | PTE_NX);

        let err = tr(&ram, gva, Access::FETCH).unwrap_err();
        assert_eq!(err, WalkError::PageFault(pf::PRESENT | pf::FETCH));
        assert!(tr(&ram, gva, Access::READ).is_ok(), "NX does not block reads");

        // With EFER.NXE clear, bit 63 is a *reserved* bit, not a permission.
        let err = translate(&ram.gm, CR0_WP, PML4, 0, 0, gva, Access::READ).unwrap_err();
        assert_eq!(err, WalkError::PageFault(pf::PRESENT | pf::RSVD));
    }

    #[test]
    fn smep_and_smap_block_supervisor_access_to_user_pages() {
        let ram = Ram::new();
        let gva = 0x4000_0000;
        map_4k(&ram, gva, P_RW_US);

        // Baseline: no SMEP/SMAP, supervisor may touch a user page.
        assert!(translate(&ram.gm, CR0_WP, PML4, 0, EFER_NXE, gva, Access::FETCH).is_ok());
        assert!(translate(&ram.gm, CR0_WP, PML4, 0, EFER_NXE, gva, Access::READ).is_ok());

        let smep = translate(&ram.gm, CR0_WP, PML4, CR4_SMEP, EFER_NXE, gva, Access::FETCH);
        assert!(smep.is_err(), "SMEP must block supervisor fetch from a user page");
        let smap = translate(&ram.gm, CR0_WP, PML4, CR4_SMAP, EFER_NXE, gva, Access::READ);
        assert!(smap.is_err(), "SMAP must block supervisor read of a user page");
        // SMEP is fetch-only, SMAP is data-only.
        assert!(translate(&ram.gm, CR0_WP, PML4, CR4_SMEP, EFER_NXE, gva, Access::READ).is_ok());
    }

    #[test]
    fn sets_accessed_and_dirty_like_hardware() {
        let ram = Ram::new();
        let gm = &ram.gm;
        let gva = 0x4000_0000;
        map_4k(&ram, gva, PTE_P | PTE_RW);
        let leaf = PT + ((gva >> 12) & 0x1ff) * 8;

        assert_eq!(gm.read_int(leaf, 8).unwrap() & (PTE_A | PTE_D), 0);

        tr(&ram, gva, Access::READ).unwrap();
        let e = gm.read_int(leaf, 8).unwrap();
        assert!(e & PTE_A != 0, "a read must set Accessed");
        assert!(e & PTE_D == 0, "a read must not set Dirty");
        // Upper levels are marked accessed too.
        assert!(gm.read_int(PML4 + ((gva >> 39) & 0x1ff) * 8, 8).unwrap() & PTE_A != 0);

        tr(&ram, gva, Access::WRITE).unwrap();
        assert!(gm.read_int(leaf, 8).unwrap() & PTE_D != 0, "a write must set Dirty");
    }

    #[test]
    fn a_denied_access_must_not_set_dirty() {
        let ram = Ram::new();
        let gm = &ram.gm;
        let gva = 0x4000_0000;
        map_4k(&ram, gva, PTE_P); // read-only
        let leaf = PT + ((gva >> 12) & 0x1ff) * 8;

        assert!(tr(&ram, gva, Access::WRITE).is_err());
        assert_eq!(
            gm.read_int(leaf, 8).unwrap() & PTE_D,
            0,
            "a faulting write must leave Dirty clear, or the guest will skip writeback"
        );
    }

    #[test]
    fn non_canonical_addresses_are_gp_not_pf() {
        let ram = Ram::new();
        let gva = 0x0001_0000_0000_0000; // bit 48 set, bit 47 clear
        assert_eq!(tr(&ram, gva, Access::READ).unwrap_err(), WalkError::NonCanonical(gva));
        // Both halves of canonical space are fine.
        assert!(matches!(tr(&ram, 0xffff_8000_0000_0000, Access::READ), Err(WalkError::PageFault(_))));
    }

    // --- the shadow itself ---------------------------------------------------

    /// Well clear of the host heap, libraries and stack, and below 2^47.
    const WINDOW: u64 = 0x0000_5000_0000_0000;
    const WINDOW_LEN: u64 = 1 << 30;

    fn shadow_with(ram: &Ram, base: u64) -> Shadow {
        let mut s = Shadow::reserve(base, WINDOW_LEN).expect("reserve window");
        s.add_backing(0, RAM_SIZE, ram.fd, 0);
        s
    }

    #[test]
    fn fill_makes_the_guest_address_really_readable() {
        let ram = Ram::new();
        let gva = WINDOW + 0x3_0000;
        map_4k(&ram, gva, PTE_P | PTE_RW);
        let sh = shadow_with(&ram, WINDOW);

        // Write through the guest-physical view...
        ram.gm.write_int(DATA + 0x40, 8, 0x0123_4567_89ab_cdef).unwrap();

        let w = tr(&ram, gva, Access::READ).unwrap();
        sh.fill(gva, &w).expect("fill");

        // ...and read it back by dereferencing the guest virtual address
        // directly, which is what guest code will do.
        // SAFETY: `fill` just mapped this page read/write.
        let seen = unsafe { std::ptr::read_volatile((gva + 0x40) as *const u64) };
        assert_eq!(seen, 0x0123_4567_89ab_cdef);

        // And a store through the GVA must land in the guest frame.
        // SAFETY: same mapping, which is writable because the PTE is.
        unsafe { std::ptr::write_volatile((gva + 0x48) as *mut u64, 0xfeed_face) };
        assert_eq!(ram.gm.read_int(DATA + 0x48, 8).unwrap(), 0xfeed_face);
    }

    #[test]
    fn read_only_guest_pte_produces_a_read_only_host_mapping() {
        let ram = Ram::new();
        let base = WINDOW + (2 << 30);
        let gva = base + 0x5_0000;
        map_4k(&ram, gva, PTE_P); // present, not writable
        let sh = shadow_with(&ram, base);

        let w = tr(&ram, gva, Access::READ).unwrap();
        sh.fill(gva, &w).unwrap();

        assert!(readable(gva), "a read-only guest page is still readable");
        assert!(
            !writable(gva),
            "the guest PTE's RW bit must reach the host mapping, or the guest \
             could write through a read-only page without ever trapping"
        );
    }

    #[test]
    fn a_large_page_at_the_window_edge_degrades_to_4k() {
        let ram = Ram::new();
        let gm = &ram.gm;
        // A 2MB guest page covering [0, 2MB), as Firecracker's identity map
        // uses -- but the window starts above it.
        //
        // The base is taken from the host's own `mmap_min_addr` rather than
        // hard-coded, so this passes whatever the floor is set to. A real boot
        // needs that floor lowered (see kvm.rs), but a unit test should not
        // depend on a host-wide sysctl to run at all.
        let floor: u64 = std::fs::read_to_string("/proc/sys/vm/mmap_min_addr")
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0x10000);
        let base = floor.max(0x1000);
        let gva = base + 0x7fe8;
        gm.write_int(PML4 + ((gva >> 39) & 0x1ff) * 8, 8, PDPT | P_RW_US).unwrap();
        gm.write_int(PDPT + ((gva >> 30) & 0x1ff) * 8, 8, PD | P_RW_US).unwrap();
        gm.write_int(PD + ((gva >> 21) & 0x1ff) * 8, 8, PTE_P | PTE_RW | PTE_PS).unwrap();

        let mut sh = Shadow::reserve(base, 1 << 20).expect("reserve");
        sh.add_backing(0, RAM_SIZE, ram.fd, 0);
        let w = tr(&ram, gva, Access::WRITE).unwrap();
        assert_eq!(w.page_size, 0x20_0000, "the guest really is using a 2MB page");

        sh.fill(gva, &w).expect("must degrade to 4K rather than refuse");
        assert!(readable(gva), "the faulting address is mapped");
        assert!(!readable(base - 1), "and page zero is still untouched");
    }

    #[test]
    fn fill_refuses_a_va_outside_the_window() {
        let ram = Ram::new();
        let gva = WINDOW + 0x5_0000;
        map_4k(&ram, gva, PTE_P | PTE_RW);
        // A window that does not contain `gva`.
        let sh = shadow_with(&ram, WINDOW + (8 << 30));

        let w = tr(&ram, gva, Access::READ).unwrap();
        assert!(sh.fill(gva, &w).is_err(), "must refuse a VA outside the window");
    }

    #[test]
    fn fill_refuses_a_frame_with_no_backing() {
        let ram = Ram::new();
        let base = WINDOW + (10 << 30);
        let gva = base + 0x1000;
        // Point the leaf at a frame past the end of guest RAM.
        map_4k(&ram, gva, PTE_P | PTE_RW);
        ram.gm
            .write_int(PT + ((gva >> 12) & 0x1ff) * 8, 8, (RAM_SIZE + 0x1000) | PTE_P | PTE_RW)
            .unwrap();
        let sh = shadow_with(&ram, base);

        let w = tr(&ram, gva, Access::READ).unwrap();
        assert!(sh.fill(gva, &w).is_err(), "must not map a frame outside guest RAM");
    }

    #[test]
    fn invlpg_and_flush_take_the_mapping_away() {
        let ram = Ram::new();
        let base = WINDOW + (4 << 30);
        let gva = base + 0x2_0000;
        map_4k(&ram, gva, PTE_P | PTE_RW);
        let sh = shadow_with(&ram, base);

        let w = tr(&ram, gva, Access::READ).unwrap();
        sh.fill(gva, &w).unwrap();
        assert!(readable(gva), "filled page must be readable");

        sh.invlpg(gva);
        assert!(!readable(gva), "invlpg must drop the shadow");

        sh.fill(gva, &w).unwrap();
        assert!(readable(gva));
        sh.flush_all();
        assert!(!readable(gva), "a CR3 write must drop everything");

        // Idempotent: neither is allowed to fail on an already-blank page.
        sh.invlpg(gva);
        sh.flush_all();
    }

    /// Probe a host address without taking a fatal signal, by making the kernel
    /// touch it on our behalf: a bad user pointer is `EFAULT`, not `SIGSEGV`.
    fn readable(addr: u64) -> bool {
        // SAFETY: `write` only reads the 8 bytes at `addr`.
        unsafe {
            let mut fds = [0i32; 2];
            assert_eq!(libc::pipe(fds.as_mut_ptr()), 0);
            let n = libc::write(fds[1], addr as *const libc::c_void, 8);
            libc::close(fds[0]);
            libc::close(fds[1]);
            n == 8
        }
    }

    /// As `readable`, but the kernel *writes* to `addr`, so a read-only mapping
    /// fails. Restores the original bytes so callers can probe live data.
    fn writable(addr: u64) -> bool {
        // SAFETY: `addr` is checked readable first, so saving and restoring the
        // 8 bytes is sound whether or not the write itself succeeds.
        unsafe {
            if !readable(addr) {
                return false;
            }
            let saved = std::ptr::read_volatile(addr as *const u64);
            let mut fds = [0i32; 2];
            assert_eq!(libc::pipe(fds.as_mut_ptr()), 0);
            assert_eq!(libc::write(fds[1], b"12345678".as_ptr() as *const _, 8), 8);
            let n = libc::read(fds[0], addr as *mut libc::c_void, 8);
            libc::close(fds[0]);
            libc::close(fds[1]);
            if n == 8 {
                std::ptr::write_volatile(addr as *mut u64, saved);
            }
            n == 8
        }
    }
}
