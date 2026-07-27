//! Guest physical memory.
//!
//! Mirrors the KVM model exactly: the VMM owns the backing pages and registers
//! them with `KVM_SET_USER_MEMORY_REGION`, handing us a `(guest_phys_addr,
//! memory_size, userspace_addr)` triple per slot. We never allocate guest RAM
//! ourselves -- we only translate GPA -> host pointer. Keeping this identical to
//! KVM's contract is what lets an unmodified Firecracker drive us.

use std::sync::atomic::{AtomicU8, Ordering};

/// A registered memory slot, equivalent to `struct kvm_userspace_memory_region`.
#[derive(Debug, Clone, Copy)]
pub struct MemSlot {
    pub slot: u32,
    pub flags: u32,
    pub guest_phys_addr: u64,
    pub memory_size: u64,
    pub userspace_addr: u64,
}

impl MemSlot {
    #[inline]
    fn contains(&self, gpa: u64) -> bool {
        gpa >= self.guest_phys_addr && gpa - self.guest_phys_addr < self.memory_size
    }
}

/// `KVM_MEM_READONLY`
pub const KVM_MEM_READONLY: u32 = 1 << 1;

#[derive(Debug, thiserror::Error)]
pub enum MemError {
    /// No slot covers this GPA. In a real machine this is an MMIO access or an
    /// abort; the caller decides which.
    #[error("unmapped guest physical address {0:#x}")]
    Unmapped(u64),
    #[error("write to read-only slot at {0:#x}")]
    ReadOnly(u64),
    #[error("access at {0:#x} len {1} straddles a slot boundary")]
    Straddle(u64, usize),
    #[error("slot {0} overlaps an existing slot")]
    Overlap(u32),
}

/// The set of registered guest memory slots.
///
/// Lookup is a linear scan with a one-entry cache. Firecracker registers a
/// handful of slots (typically 2: below and above the 3G PCI hole), so a scan
/// beats any tree, and the cache makes the common case a single compare.
#[derive(Debug, Default)]
pub struct GuestMemory {
    slots: Vec<MemSlot>,
}

impl GuestMemory {
    pub fn new() -> Self {
        Self { slots: Vec::new() }
    }

    pub fn slots(&self) -> &[MemSlot] {
        &self.slots
    }

    /// Register / update / delete a slot, matching `KVM_SET_USER_MEMORY_REGION`.
    /// A `memory_size` of 0 deletes the slot.
    pub fn set_slot(&mut self, region: MemSlot) -> Result<(), MemError> {
        self.slots.retain(|s| s.slot != region.slot);
        if region.memory_size == 0 {
            return Ok(());
        }
        // KVM rejects overlapping GPA ranges across distinct slots.
        for s in &self.slots {
            let a0 = region.guest_phys_addr;
            let a1 = a0.saturating_add(region.memory_size);
            let b0 = s.guest_phys_addr;
            let b1 = b0.saturating_add(s.memory_size);
            if a0 < b1 && b0 < a1 {
                return Err(MemError::Overlap(region.slot));
            }
        }
        self.slots.push(region);
        Ok(())
    }

    #[inline]
    fn find(&self, gpa: u64) -> Option<&MemSlot> {
        self.slots.iter().find(|s| s.contains(gpa))
    }

    /// Translate a GPA to a host virtual address, checking that `len` bytes fit
    /// inside a single slot.
    #[inline]
    pub fn host_addr(&self, gpa: u64, len: usize, write: bool) -> Result<*mut u8, MemError> {
        let slot = self.find(gpa).ok_or(MemError::Unmapped(gpa))?;
        let off = gpa - slot.guest_phys_addr;
        if off + len as u64 > slot.memory_size {
            return Err(MemError::Straddle(gpa, len));
        }
        if write && slot.flags & KVM_MEM_READONLY != 0 {
            return Err(MemError::ReadOnly(gpa));
        }
        Ok((slot.userspace_addr + off) as *mut u8)
    }

    /// True if the GPA is backed by RAM. A false result means the access should
    /// become an MMIO exit to the VMM.
    #[inline]
    pub fn is_ram(&self, gpa: u64) -> bool {
        self.find(gpa).is_some()
    }

    pub fn read(&self, gpa: u64, buf: &mut [u8]) -> Result<(), MemError> {
        let p = self.host_addr(gpa, buf.len(), false)?;
        // SAFETY: `host_addr` validated that `buf.len()` bytes starting at `gpa`
        // lie within one slot, so `p..p+len` is inside the VMM's mapping.
        unsafe { std::ptr::copy_nonoverlapping(p, buf.as_mut_ptr(), buf.len()) };
        Ok(())
    }

    pub fn write(&self, gpa: u64, buf: &[u8]) -> Result<(), MemError> {
        let p = self.host_addr(gpa, buf.len(), true)?;
        // SAFETY: as above, with the slot's read-only flag also checked.
        unsafe { std::ptr::copy_nonoverlapping(buf.as_ptr(), p, buf.len()) };
        Ok(())
    }

    /// Read a little-endian integer of 1/2/4/8 bytes.
    #[inline]
    pub fn read_int(&self, gpa: u64, size: u8) -> Result<u64, MemError> {
        let mut b = [0u8; 8];
        self.read(gpa, &mut b[..size as usize])?;
        Ok(u64::from_le_bytes(b))
    }

    /// Write a little-endian integer of 1/2/4/8 bytes.
    #[inline]
    pub fn write_int(&self, gpa: u64, size: u8, val: u64) -> Result<(), MemError> {
        let b = val.to_le_bytes();
        self.write(gpa, &b[..size as usize])
    }

    /// Atomic compare-exchange on a guest byte-range, used by `lock cmpxchg`.
    ///
    /// Guest atomics must stay atomic with respect to other vCPU threads, which
    /// in this design are real host threads sharing the same mapping. Doing this
    /// with a plain read-modify-write would let two vCPUs interleave and break
    /// the guest's spinlocks.
    pub fn cmpxchg(
        &self,
        gpa: u64,
        size: u8,
        expected: u64,
        new: u64,
    ) -> Result<(u64, bool), MemError> {
        let p = self.host_addr(gpa, size as usize, true)?;
        // SAFETY: `host_addr` bounds-checked the access. The atomic intrinsics
        // below require natural alignment; unaligned guest atomics fall back to
        // a non-atomic path, which matches what we can do without a lock prefix
        // on split cache lines.
        unsafe {
            macro_rules! cas {
                ($t:ty, $a:ty) => {{
                    if p as usize % std::mem::size_of::<$t>() != 0 {
                        let cur = self.read_int(gpa, size)?;
                        if cur == expected {
                            self.write_int(gpa, size, new)?;
                            return Ok((cur, true));
                        }
                        return Ok((cur, false));
                    }
                    let a = &*(p as *const $a);
                    match a.compare_exchange(
                        expected as $t,
                        new as $t,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    ) {
                        Ok(v) => (v as u64, true),
                        Err(v) => (v as u64, false),
                    }
                }};
            }
            let r = match size {
                1 => cas!(u8, std::sync::atomic::AtomicU8),
                2 => cas!(u16, std::sync::atomic::AtomicU16),
                4 => cas!(u32, std::sync::atomic::AtomicU32),
                8 => cas!(u64, std::sync::atomic::AtomicU64),
                _ => return Err(MemError::Straddle(gpa, size as usize)),
            };
            Ok(r)
        }
    }

    /// Atomic read-modify-write returning the previous value, for `lock xadd`,
    /// `lock or`, and friends.
    pub fn atomic_rmw(
        &self,
        gpa: u64,
        size: u8,
        f: impl Fn(u64) -> u64,
    ) -> Result<u64, MemError> {
        loop {
            let cur = self.read_int(gpa, size)?;
            let new = f(cur);
            let (observed, ok) = self.cmpxchg(gpa, size, cur, new)?;
            if ok {
                return Ok(cur);
            }
            let _ = observed;
        }
    }

    /// Fetch a byte with an acquire load, used when the emulator needs to read
    /// memory another vCPU may be concurrently writing (e.g. instruction fetch
    /// racing a text patch).
    #[inline]
    pub fn read_u8_atomic(&self, gpa: u64) -> Result<u8, MemError> {
        let p = self.host_addr(gpa, 1, false)?;
        // SAFETY: one byte validated in-slot above.
        unsafe { Ok((*(p as *const AtomicU8)).load(Ordering::Acquire)) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn backing(size: usize) -> (Vec<u8>, u64) {
        let v = vec![0u8; size];
        let addr = v.as_ptr() as u64;
        (v, addr)
    }

    #[test]
    fn slot_translation_and_rw() {
        let (mut _b, addr) = backing(0x2000);
        let mut gm = GuestMemory::new();
        gm.set_slot(MemSlot {
            slot: 0,
            flags: 0,
            guest_phys_addr: 0x1_0000,
            memory_size: 0x2000,
            userspace_addr: addr,
        })
        .unwrap();

        gm.write_int(0x1_0000, 8, 0xdead_beef_cafe_babe).unwrap();
        assert_eq!(gm.read_int(0x1_0000, 8).unwrap(), 0xdead_beef_cafe_babe);
        assert_eq!(gm.read_int(0x1_0000, 2).unwrap(), 0xbabe);
        assert!(gm.is_ram(0x1_0fff));
        assert!(!gm.is_ram(0x9_0000));
        // An access running off the end of the slot must be refused, not wrap.
        assert!(matches!(
            gm.read_int(0x1_1fff, 8),
            Err(MemError::Straddle(..))
        ));
    }

    #[test]
    fn readonly_slot_rejects_writes() {
        let (mut _b, addr) = backing(0x1000);
        let mut gm = GuestMemory::new();
        gm.set_slot(MemSlot {
            slot: 0,
            flags: KVM_MEM_READONLY,
            guest_phys_addr: 0,
            memory_size: 0x1000,
            userspace_addr: addr,
        })
        .unwrap();
        assert!(gm.read_int(0, 4).is_ok());
        assert!(matches!(gm.write_int(0, 4, 1), Err(MemError::ReadOnly(_))));
    }

    #[test]
    fn overlapping_slots_rejected_and_zero_size_deletes() {
        let (mut _b, addr) = backing(0x4000);
        let mut gm = GuestMemory::new();
        gm.set_slot(MemSlot {
            slot: 0,
            flags: 0,
            guest_phys_addr: 0,
            memory_size: 0x2000,
            userspace_addr: addr,
        })
        .unwrap();
        assert!(gm
            .set_slot(MemSlot {
                slot: 1,
                flags: 0,
                guest_phys_addr: 0x1000,
                memory_size: 0x1000,
                userspace_addr: addr,
            })
            .is_err());
        // size 0 deletes
        gm.set_slot(MemSlot {
            slot: 0,
            flags: 0,
            guest_phys_addr: 0,
            memory_size: 0,
            userspace_addr: 0,
        })
        .unwrap();
        assert!(!gm.is_ram(0));
    }

    #[test]
    fn cmpxchg_semantics() {
        let (mut _b, addr) = backing(0x1000);
        let mut gm = GuestMemory::new();
        gm.set_slot(MemSlot {
            slot: 0,
            flags: 0,
            guest_phys_addr: 0,
            memory_size: 0x1000,
            userspace_addr: addr,
        })
        .unwrap();
        gm.write_int(0, 8, 5).unwrap();
        assert_eq!(gm.cmpxchg(0, 8, 5, 9).unwrap(), (5, true));
        assert_eq!(gm.read_int(0, 8).unwrap(), 9);
        assert_eq!(gm.cmpxchg(0, 8, 5, 11).unwrap(), (9, false));
        assert_eq!(gm.read_int(0, 8).unwrap(), 9);
    }
}
