//! Cascaded 8259A programmable interrupt controllers.
//!
//! Two chips: a master at ports `0x20`/`0x21` and a slave at `0xa0`/`0xa1`,
//! wired through master IRQ2. What makes them awkward is that the register at
//! each port means something different depending on where you are in the
//! initialisation sequence, so the state machine below is the point of the
//! device rather than an implementation detail.
//!
//! Linux always reprograms the vector bases (the BIOS legacy of 0x08 collides
//! with the CPU's own exception vectors), so nothing here assumes a base.
//!
//! # Scope
//!
//! Fixed priority, normal (non-automatic) EOI, and the specific/non-specific EOI
//! commands. Rotating priority, buffered mode and special-mask mode are accepted
//! but not modelled -- Linux uses none of them.

/// Master command / status port.
pub const PORT_MASTER_CMD: u16 = 0x20;
/// Master data / mask port.
pub const PORT_MASTER_DATA: u16 = 0x21;
pub const PORT_SLAVE_CMD: u16 = 0xa0;
pub const PORT_SLAVE_DATA: u16 = 0xa1;

/// The master IRQ line the slave cascades into.
const CASCADE_IRQ: u8 = 2;

/// Where a chip is in its ICW1..ICW4 initialisation sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InitState {
    Ready,
    ExpectIcw2,
    ExpectIcw3,
    ExpectIcw4,
}

#[derive(Debug)]
struct Chip {
    /// Interrupt request register: lines that have gone active.
    irr: u8,
    /// In-service register: lines currently being handled, awaiting EOI.
    isr: u8,
    /// Interrupt mask register: a set bit *disables* that line.
    imr: u8,
    /// Vector base programmed by ICW2.
    base: u8,
    init: InitState,
    /// ICW1 said a fourth initialisation word follows.
    expect_icw4: bool,
    /// OCW3 selected the ISR rather than the IRR for command-port reads.
    read_isr: bool,
}

impl Default for Chip {
    fn default() -> Self {
        Chip {
            irr: 0,
            isr: 0,
            // Everything masked until the guest says otherwise, which is the
            // state Linux expects to find after its own init.
            imr: 0xff,
            base: 0,
            init: InitState::Ready,
            expect_icw4: false,
            read_isr: false,
        }
    }
}

impl Chip {
    /// Lowest-numbered unmasked pending line, if it outranks whatever is already
    /// in service. Priority is fixed: IRQ0 is highest.
    fn pending(&self) -> Option<u8> {
        let ready = self.irr & !self.imr;
        if ready == 0 {
            return None;
        }
        let irq = ready.trailing_zeros() as u8;
        // A lower-numbered line preempts; anything else waits for EOI.
        if self.isr != 0 && self.isr.trailing_zeros() as u8 <= irq {
            return None;
        }
        Some(irq)
    }

    fn command(&mut self, value: u8) {
        if value & 0x10 != 0 {
            // ICW1: begins initialisation and resets the sequence.
            self.expect_icw4 = value & 1 != 0;
            self.init = InitState::ExpectIcw2;
            self.imr = 0;
            self.isr = 0;
            self.irr = 0;
            return;
        }
        if value & 0x08 != 0 {
            // OCW3: only the read-register select matters to us.
            if value & 0x02 != 0 {
                self.read_isr = value & 1 != 0;
            }
            return;
        }
        // OCW2: end-of-interrupt.
        match value >> 5 {
            // Non-specific EOI clears the highest-priority in-service bit.
            0b001 => {
                if self.isr != 0 {
                    self.isr &= !(1 << self.isr.trailing_zeros());
                }
            }
            // Specific EOI names the line.
            0b011 => self.isr &= !(1 << (value & 7)),
            _ => {}
        }
    }

    fn data(&mut self, value: u8) {
        match self.init {
            InitState::ExpectIcw2 => {
                // ICW2 carries the vector base; the low three bits are the line
                // number and are ignored.
                self.base = value & 0xf8;
                self.init = InitState::ExpectIcw3;
            }
            InitState::ExpectIcw3 => {
                self.init = if self.expect_icw4 {
                    InitState::ExpectIcw4
                } else {
                    InitState::Ready
                };
            }
            InitState::ExpectIcw4 => self.init = InitState::Ready,
            // Once initialised, the data port is the interrupt mask.
            InitState::Ready => self.imr = value,
        }
    }

    fn read_command(&self) -> u8 {
        if self.read_isr {
            self.isr
        } else {
            self.irr
        }
    }
}

/// The cascaded pair, presented as one device.
#[derive(Debug, Default)]
pub struct Pic {
    master: Chip,
    slave: Chip,
}

impl Pic {
    pub fn new() -> Pic {
        Pic::default()
    }

    /// True if this device owns `port`.
    pub fn claims(port: u16) -> bool {
        matches!(port, PORT_MASTER_CMD | PORT_MASTER_DATA | PORT_SLAVE_CMD | PORT_SLAVE_DATA)
    }

    /// Assert one of the 16 legacy IRQ lines. 0-7 are the master, 8-15 the slave.
    pub fn raise(&mut self, irq: u8) {
        if irq < 8 {
            self.master.irr |= 1 << irq;
        } else if irq < 16 {
            self.slave.irr |= 1 << (irq - 8);
            // The slave reaches the CPU only through the cascade line.
            self.master.irr |= 1 << CASCADE_IRQ;
        }
    }

    /// Deassert a line, for level-triggered sources that go quiet.
    pub fn lower(&mut self, irq: u8) {
        if irq < 8 {
            self.master.irr &= !(1 << irq);
        } else if irq < 16 {
            self.slave.irr &= !(1 << (irq - 8));
            if self.slave.irr == 0 {
                self.master.irr &= !(1 << CASCADE_IRQ);
            }
        }
    }

    /// Take the highest-priority deliverable interrupt, moving it from the
    /// request register to the in-service register and returning its vector.
    ///
    /// Returns `None` when nothing is pending, everything is masked, or a
    /// higher-priority interrupt is still awaiting EOI.
    pub fn acknowledge(&mut self) -> Option<u8> {
        let irq = self.master.pending()?;
        if irq == CASCADE_IRQ {
            // The cascade is only real if the slave actually has something.
            let sirq = self.slave.pending()?;
            self.master.irr &= !(1 << CASCADE_IRQ);
            self.master.isr |= 1 << CASCADE_IRQ;
            self.slave.irr &= !(1 << sirq);
            self.slave.isr |= 1 << sirq;
            return Some(self.slave.base + sirq);
        }
        self.master.irr &= !(1 << irq);
        self.master.isr |= 1 << irq;
        Some(self.master.base + irq)
    }

    pub fn read(&mut self, port: u16) -> u8 {
        match port {
            PORT_MASTER_CMD => self.master.read_command(),
            PORT_MASTER_DATA => self.master.imr,
            PORT_SLAVE_CMD => self.slave.read_command(),
            PORT_SLAVE_DATA => self.slave.imr,
            _ => 0xff,
        }
    }

    pub fn write(&mut self, port: u16, value: u8) {
        match port {
            PORT_MASTER_CMD => self.master.command(value),
            PORT_MASTER_DATA => self.master.data(value),
            PORT_SLAVE_CMD => self.slave.command(value),
            PORT_SLAVE_DATA => self.slave.data(value),
            _ => {}
        }
    }

    /// Vector base the master was programmed with, for diagnostics.
    pub fn master_base(&self) -> u8 {
        self.master.base
    }
    pub fn slave_base(&self) -> u8 {
        self.slave.base
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The exact sequence Linux's `init_8259A()` writes.
    fn init(p: &mut Pic, master_base: u8, slave_base: u8) {
        p.write(PORT_MASTER_CMD, 0x11); // ICW1: edge, cascade, ICW4 follows
        p.write(PORT_MASTER_DATA, master_base); // ICW2: vector base
        p.write(PORT_MASTER_DATA, 1 << CASCADE_IRQ); // ICW3: slave on IRQ2
        p.write(PORT_MASTER_DATA, 0x01); // ICW4: 8086 mode

        p.write(PORT_SLAVE_CMD, 0x11);
        p.write(PORT_SLAVE_DATA, slave_base);
        p.write(PORT_SLAVE_DATA, CASCADE_IRQ); // ICW3: cascade identity
        p.write(PORT_SLAVE_DATA, 0x01);

        // Unmask everything.
        p.write(PORT_MASTER_DATA, 0x00);
        p.write(PORT_SLAVE_DATA, 0x00);
    }

    #[test]
    fn claims_only_its_own_ports() {
        for p in [0x20, 0x21, 0xa0, 0xa1] {
            assert!(Pic::claims(p));
        }
        for p in [0x22, 0x1f, 0xa2, 0x40] {
            assert!(!Pic::claims(p));
        }
    }

    #[test]
    fn initialisation_sequence_sets_the_vector_bases() {
        let mut p = Pic::new();
        init(&mut p, 0x30, 0x38);
        assert_eq!(p.master_base(), 0x30);
        assert_eq!(p.slave_base(), 0x38);
    }

    #[test]
    fn the_data_port_is_the_mask_only_after_initialisation() {
        let mut p = Pic::new();
        // Mid-sequence, a data write is ICW2, not a mask.
        p.write(PORT_MASTER_CMD, 0x11);
        p.write(PORT_MASTER_DATA, 0x30);
        assert_eq!(p.master_base(), 0x30);
        assert_ne!(p.read(PORT_MASTER_DATA), 0x30, "that write was ICW2, not the IMR");

        p.write(PORT_MASTER_DATA, 0x04);
        p.write(PORT_MASTER_DATA, 0x01);
        // Now the same port is the mask.
        p.write(PORT_MASTER_DATA, 0xfe);
        assert_eq!(p.read(PORT_MASTER_DATA), 0xfe);
    }

    #[test]
    fn irq0_becomes_the_programmed_vector() {
        let mut p = Pic::new();
        init(&mut p, 0x30, 0x38);
        p.raise(0);
        assert_eq!(p.acknowledge(), Some(0x30), "IRQ0 -> master base + 0");
        assert_eq!(p.acknowledge(), None, "nothing left pending");
    }

    #[test]
    fn masked_lines_do_not_deliver() {
        let mut p = Pic::new();
        init(&mut p, 0x30, 0x38);
        p.write(PORT_MASTER_DATA, 0x01); // mask IRQ0
        p.raise(0);
        assert_eq!(p.acknowledge(), None, "masked");

        // Unmasking releases the still-pending request.
        p.write(PORT_MASTER_DATA, 0x00);
        assert_eq!(p.acknowledge(), Some(0x30));
    }

    #[test]
    fn lower_numbered_lines_win_and_block_until_eoi() {
        let mut p = Pic::new();
        init(&mut p, 0x30, 0x38);
        p.raise(3);
        p.raise(1);
        assert_eq!(p.acknowledge(), Some(0x31), "IRQ1 outranks IRQ3");
        // IRQ3 is lower priority, so it waits for the EOI.
        assert_eq!(p.acknowledge(), None);

        p.write(PORT_MASTER_CMD, 0x20); // non-specific EOI
        assert_eq!(p.acknowledge(), Some(0x33));
    }

    #[test]
    fn slave_interrupts_arrive_through_the_cascade() {
        let mut p = Pic::new();
        init(&mut p, 0x30, 0x38);
        p.raise(9); // slave line 1
        assert_eq!(p.acknowledge(), Some(0x39), "slave base + 1");

        // Both chips are now in service and both need an EOI, which is why
        // Linux's handler sends two.
        p.raise(10);
        assert_eq!(p.acknowledge(), None, "cascade still in service");
        p.write(PORT_SLAVE_CMD, 0x20);
        p.write(PORT_MASTER_CMD, 0x20);
        assert_eq!(p.acknowledge(), Some(0x3a));
    }

    #[test]
    fn specific_eoi_clears_the_named_line() {
        let mut p = Pic::new();
        init(&mut p, 0x30, 0x38);
        p.raise(4);
        assert_eq!(p.acknowledge(), Some(0x34));
        p.write(PORT_MASTER_CMD, 0x60 | 4); // specific EOI for IRQ4
        p.raise(5);
        assert_eq!(p.acknowledge(), Some(0x35));
    }

    #[test]
    fn ocw3_selects_which_register_the_command_port_reads() {
        let mut p = Pic::new();
        init(&mut p, 0x30, 0x38);
        p.raise(2 + 1); // IRQ3
        assert_eq!(p.read(PORT_MASTER_CMD), 0b1000, "IRR by default");

        p.write(PORT_MASTER_CMD, 0x0b); // OCW3: read ISR
        assert_eq!(p.read(PORT_MASTER_CMD), 0, "nothing in service yet");
        p.acknowledge();
        assert_eq!(p.read(PORT_MASTER_CMD), 0b1000, "now ISR shows IRQ3");

        p.write(PORT_MASTER_CMD, 0x0a); // OCW3: back to IRR
        assert_eq!(p.read(PORT_MASTER_CMD), 0);
    }

    #[test]
    fn re_initialising_clears_pending_state() {
        let mut p = Pic::new();
        init(&mut p, 0x30, 0x38);
        p.raise(1);
        p.acknowledge();
        // Linux re-inits the PIC during boot; leftover in-service state would
        // wedge every later interrupt.
        init(&mut p, 0x30, 0x38);
        p.raise(5);
        assert_eq!(p.acknowledge(), Some(0x35));
    }
}
