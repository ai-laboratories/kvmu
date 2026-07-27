//! I/O APIC.
//!
//! The piece that turns a device's interrupt line into a vector aimed at a
//! LAPIC. Firecracker's virtio-mmio devices reach the guest this way, so this is
//! what `irqfd` will sit on top of.
//!
//! Programming is via an index/data register pair rather than a flat register
//! file: write a register number to `IOREGSEL` at offset 0, then read or write
//! `IOWIN` at offset 0x10. Each of the 24 redirection entries is 64 bits and is
//! therefore reached as two consecutive indices.
//!
//! # Level vs edge is the part that matters
//!
//! A level-triggered entry sets **remote IRR** on delivery and will not deliver
//! again until the LAPIC's EOI clears it. That is what stops a still-asserted
//! device line from re-interrupting the guest in a loop before its handler has
//! had a chance to quiesce the device. Edge-triggered entries have no such
//! interlock. Getting this backwards produces either a livelock or a lost
//! interrupt, so both paths are tested.

use crate::vcpu::IrqLine;

/// Guest-physical base of the I/O APIC window, and its size.
pub const IOAPIC_BASE: u64 = 0xfec0_0000;
pub const IOAPIC_SIZE: u64 = 0x20;

/// Offset of the index register.
const IOREGSEL: u64 = 0x00;
/// Offset of the data window.
const IOWIN: u64 = 0x10;

const REG_ID: u32 = 0x00;
const REG_VERSION: u32 = 0x01;
const REG_ARB: u32 = 0x02;
const REG_REDIR_BASE: u32 = 0x10;

/// Number of redirection entries. 24 is what every PC-compatible I/O APIC has.
pub const NUM_GSI: usize = 24;

// Redirection-entry bits.
const ENTRY_MASKED: u64 = 1 << 16;
const ENTRY_TRIGGER_LEVEL: u64 = 1 << 15;
const ENTRY_REMOTE_IRR: u64 = 1 << 14;
/// Bits software may not write: delivery status (12) and remote IRR (14).
const ENTRY_RO_MASK: u64 = (1 << 12) | ENTRY_REMOTE_IRR;

#[derive(Debug)]
pub struct IoApic {
    id: u32,
    /// The index register, latched by a write to IOREGSEL.
    sel: u32,
    redir: [u64; NUM_GSI],
    /// Which level-triggered lines are currently asserted by their device.
    asserted: u32,
    irq: IrqLine,
}

impl IoApic {
    pub fn new(irq: IrqLine) -> IoApic {
        IoApic {
            id: 0,
            sel: 0,
            // Every entry comes up masked, which is the state firmware leaves
            // and what Linux expects to find.
            redir: [ENTRY_MASKED; NUM_GSI],
            asserted: 0,
            irq,
        }
    }

    /// True if this device owns `gpa`.
    pub fn claims(gpa: u64) -> bool {
        (IOAPIC_BASE..IOAPIC_BASE + IOAPIC_SIZE).contains(&gpa)
    }

    pub fn read(&mut self, off: u64, size: u8) -> u64 {
        if size != 4 {
            return 0;
        }
        match off {
            IOREGSEL => self.sel as u64,
            IOWIN => self.read_indexed() as u64,
            _ => 0,
        }
    }

    pub fn write(&mut self, off: u64, size: u8, value: u64) {
        if size != 4 {
            return;
        }
        match off {
            IOREGSEL => self.sel = value as u32 & 0xff,
            IOWIN => self.write_indexed(value as u32),
            _ => {}
        }
    }

    fn read_indexed(&self) -> u32 {
        match self.sel {
            REG_ID => self.id << 24,
            // Version 0x11, and bits 23:16 hold the *maximum* entry index, one
            // less than the count.
            REG_VERSION => 0x11 | (((NUM_GSI - 1) as u32) << 16),
            REG_ARB => self.id << 24,
            r if r >= REG_REDIR_BASE => {
                let idx = ((r - REG_REDIR_BASE) / 2) as usize;
                if idx >= NUM_GSI {
                    return 0;
                }
                let e = self.redir[idx];
                if (r - REG_REDIR_BASE) % 2 == 0 {
                    e as u32
                } else {
                    (e >> 32) as u32
                }
            }
            _ => 0,
        }
    }

    fn write_indexed(&mut self, value: u32) {
        match self.sel {
            REG_ID => self.id = (value >> 24) & 0xf,
            // Version and arbitration are read-only.
            REG_VERSION | REG_ARB => {}
            r if r >= REG_REDIR_BASE => {
                let idx = ((r - REG_REDIR_BASE) / 2) as usize;
                if idx >= NUM_GSI {
                    return;
                }
                let e = self.redir[idx];
                let new = if (r - REG_REDIR_BASE) % 2 == 0 {
                    // Preserve the bits software is not allowed to set.
                    (e & !0xffff_ffff) | (value as u64 & !ENTRY_RO_MASK) | (e & ENTRY_RO_MASK)
                } else {
                    (e & 0xffff_ffff) | ((value as u64) << 32)
                };
                self.redir[idx] = new;
                // Unmasking a level line that is still asserted must deliver it,
                // or the interrupt is lost until the device toggles again.
                if new & ENTRY_MASKED == 0
                    && new & ENTRY_TRIGGER_LEVEL != 0
                    && self.asserted & (1 << idx) != 0
                {
                    self.deliver(idx);
                }
            }
            _ => {}
        }
    }

    /// Assert a GSI. Returns the vector delivered, if any.
    pub fn raise(&mut self, gsi: usize) -> Option<u8> {
        if gsi >= NUM_GSI {
            return None;
        }
        if self.redir[gsi] & ENTRY_TRIGGER_LEVEL != 0 {
            self.asserted |= 1 << gsi;
        }
        self.deliver(gsi)
    }

    /// Deassert a level-triggered GSI.
    pub fn lower(&mut self, gsi: usize) {
        if gsi < NUM_GSI {
            self.asserted &= !(1 << gsi);
        }
    }

    fn deliver(&mut self, gsi: usize) -> Option<u8> {
        let e = self.redir[gsi];
        if e & ENTRY_MASKED != 0 {
            return None;
        }
        // A level line already in service does not deliver again until EOI.
        if e & ENTRY_TRIGGER_LEVEL != 0 {
            if e & ENTRY_REMOTE_IRR != 0 {
                return None;
            }
            self.redir[gsi] |= ENTRY_REMOTE_IRR;
        }
        let vector = (e & 0xff) as u8;
        self.irq.raise(vector);
        Some(vector)
    }

    /// The guest wrote the LAPIC's EOI register. Clear remote IRR on every
    /// level entry carrying this vector, and re-deliver any whose line is still
    /// asserted -- which is exactly how a device that has not been quiesced
    /// keeps interrupting.
    pub fn eoi(&mut self, vector: u8) {
        for gsi in 0..NUM_GSI {
            let e = self.redir[gsi];
            if e & ENTRY_TRIGGER_LEVEL != 0
                && e & ENTRY_REMOTE_IRR != 0
                && (e & 0xff) as u8 == vector
            {
                self.redir[gsi] &= !ENTRY_REMOTE_IRR;
                if self.asserted & (1 << gsi) != 0 {
                    self.deliver(gsi);
                }
            }
        }
    }

    /// The raw redirection entry, for diagnostics and tests.
    pub fn entry(&self, gsi: usize) -> u64 {
        self.redir[gsi]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ioapic() -> (IoApic, IrqLine) {
        let irq = IrqLine::new();
        (IoApic::new(irq.clone()), irq)
    }

    /// Program redirection entry `gsi` through the index/data pair, as a guest
    /// driver does.
    fn program(io: &mut IoApic, gsi: usize, low: u32, high: u32) {
        io.write(IOREGSEL, 4, (REG_REDIR_BASE + 2 * gsi as u32) as u64);
        io.write(IOWIN, 4, low as u64);
        io.write(IOREGSEL, 4, (REG_REDIR_BASE + 2 * gsi as u32 + 1) as u64);
        io.write(IOWIN, 4, high as u64);
    }

    fn read_reg(io: &mut IoApic, reg: u32) -> u32 {
        io.write(IOREGSEL, 4, reg as u64);
        io.read(IOWIN, 4) as u32
    }

    #[test]
    fn claims_only_its_own_window() {
        assert!(IoApic::claims(0xfec0_0000) && IoApic::claims(0xfec0_0010));
        assert!(!IoApic::claims(0xfec0_0020) && !IoApic::claims(0xfee0_0000));
    }

    #[test]
    fn version_reports_the_maximum_entry_index_not_the_count() {
        let (mut io, _) = ioapic();
        let v = read_reg(&mut io, REG_VERSION);
        assert_eq!(v & 0xff, 0x11);
        assert_eq!((v >> 16) & 0xff, 23, "24 entries means a maximum index of 23");
    }

    #[test]
    fn entries_come_up_masked() {
        let (mut io, _) = ioapic();
        for gsi in 0..NUM_GSI {
            assert_eq!(
                read_reg(&mut io, REG_REDIR_BASE + 2 * gsi as u32) & (1 << 16),
                1 << 16,
                "gsi {gsi} must reset masked"
            );
        }
    }

    #[test]
    fn the_index_data_pair_round_trips_both_halves() {
        let (mut io, _) = ioapic();
        program(&mut io, 5, 0x0000_a5f3, 0x0f00_0000);
        assert_eq!(read_reg(&mut io, REG_REDIR_BASE + 10), 0xa5f3);
        assert_eq!(read_reg(&mut io, REG_REDIR_BASE + 11), 0x0f00_0000);
    }

    #[test]
    fn an_unmasked_entry_delivers_its_vector() {
        let (mut io, irq) = ioapic();
        program(&mut io, 4, 0x42, 0); // vector 0x42, edge, unmasked
        assert_eq!(io.raise(4), Some(0x42));
        assert_eq!(irq.highest(), Some(0x42), "the vector must reach the vCPU");
    }

    #[test]
    fn a_masked_entry_delivers_nothing() {
        let (mut io, irq) = ioapic();
        program(&mut io, 4, 0x42 | (1 << 16), 0);
        assert_eq!(io.raise(4), None);
        assert!(irq.highest().is_none());
    }

    #[test]
    fn edge_triggered_lines_redeliver_freely() {
        let (mut io, _) = ioapic();
        program(&mut io, 7, 0x50, 0); // edge
        assert_eq!(io.raise(7), Some(0x50));
        assert_eq!(io.raise(7), Some(0x50), "edge has no in-service interlock");
        assert_eq!(io.entry(7) & (1 << 14), 0, "edge must not set remote IRR");
    }

    #[test]
    fn level_triggered_lines_hold_off_until_eoi() {
        let (mut io, _) = ioapic();
        program(&mut io, 9, 0x60 | (1 << 15), 0); // level-triggered
        assert_eq!(io.raise(9), Some(0x60));
        assert_ne!(io.entry(9) & (1 << 14), 0, "remote IRR must be set");

        // The device is still asserting, but the guest has not finished with it.
        assert_eq!(io.raise(9), None, "must not re-interrupt before EOI");

        // EOI while the line is still asserted re-delivers, which is how a
        // device that has not been quiesced keeps interrupting.
        io.eoi(0x60);
        assert_ne!(io.entry(9) & (1 << 14), 0, "redelivered, so remote IRR is set again");

        // Once the device drops its line, EOI leaves it quiet.
        io.lower(9);
        io.eoi(0x60);
        assert_eq!(io.entry(9) & (1 << 14), 0);
        assert_eq!(io.raise(9), Some(0x60), "and a fresh assertion works");
    }

    #[test]
    fn eoi_for_an_unrelated_vector_changes_nothing() {
        let (mut io, _) = ioapic();
        program(&mut io, 9, 0x60 | (1 << 15), 0);
        io.raise(9);
        io.eoi(0x61);
        assert_ne!(io.entry(9) & (1 << 14), 0, "a different vector must not clear it");
    }

    #[test]
    fn unmasking_a_still_asserted_level_line_delivers_it() {
        let (mut io, irq) = ioapic();
        // Masked and level-triggered; the device asserts while it is masked.
        program(&mut io, 3, 0x70 | (1 << 15) | (1 << 16), 0);
        assert_eq!(io.raise(3), None);
        assert!(irq.highest().is_none());

        // Unmasking must not lose the still-pending line.
        io.write(IOREGSEL, 4, (REG_REDIR_BASE + 6) as u64);
        io.write(IOWIN, 4, (0x70 | (1 << 15)) as u64);
        assert_eq!(irq.highest(), Some(0x70), "the asserted line delivers on unmask");
    }

    #[test]
    fn software_cannot_write_the_read_only_status_bits() {
        let (mut io, _) = ioapic();
        program(&mut io, 2, 0x30 | (1 << 15), 0);
        io.raise(2); // sets remote IRR
        assert_ne!(io.entry(2) & (1 << 14), 0);

        // A driver rewriting the entry must not be able to clear remote IRR by
        // hand; only EOI does that.
        io.write(IOREGSEL, 4, (REG_REDIR_BASE + 4) as u64);
        io.write(IOWIN, 4, (0x30 | (1 << 15)) as u64);
        assert_ne!(io.entry(2) & (1 << 14), 0, "remote IRR is read-only to software");
    }

    #[test]
    fn out_of_range_indices_are_ignored() {
        let (mut io, _) = ioapic();
        io.write(IOREGSEL, 4, 0xff);
        io.write(IOWIN, 4, 0xdead_beef); // must not panic or corrupt
        assert_eq!(io.read(IOWIN, 4), 0);
        assert_eq!(io.raise(99), None);
    }

    #[test]
    fn non_dword_accesses_are_refused() {
        let (mut io, _) = ioapic();
        io.write(IOREGSEL, 1, REG_VERSION as u64);
        assert_eq!(io.read(IOWIN, 8), 0);
    }
}
