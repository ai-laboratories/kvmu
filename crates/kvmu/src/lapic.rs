//! Local APIC.
//!
//! Firecracker requires an in-kernel irqchip (`KVM_CREATE_IRQCHIP`), so LAPIC
//! accesses must be serviced *inside* kvmu and never surface as an MMIO exit.
//! The guest's `mov` to `0xfee000xx` faults, the shadow MMU sees a GPA with no
//! RAM behind it, and the access is handed here instead of to the VMM.
//!
//! # Time
//!
//! The timer is driven by an injected nanosecond clock rather than reading one
//! itself. That keeps it deterministic under test -- a timer you cannot single
//! step is a timer you cannot debug -- and lets the VMM decide whether ticks
//! come from a `timerfd`, a poll in the run loop, or a synthetic clock.
//!
//! # What is deliberately absent
//!
//! IPIs (the ICR delivers to other vCPUs, and SMP is not wired up), the IOAPIC,
//! and the 8259/PIT. The last one matters: Linux calibrates the LAPIC timer
//! against the PIT or HPET, so a guest kernel will not trust this timer's
//! frequency until one of those exists. See PROGRESS.md.

use crate::vcpu::IrqLine;

/// Guest-physical base of the LAPIC register page, and its default in `IA32_APIC_BASE`.
pub const LAPIC_BASE: u64 = 0xfee0_0000;
pub const LAPIC_SIZE: u64 = 0x1000;

// Register offsets, all 16-byte spaced as the architecture defines them.
pub mod reg {
    pub const ID: u64 = 0x020;
    pub const VERSION: u64 = 0x030;
    pub const TPR: u64 = 0x080;
    pub const PPR: u64 = 0x0a0;
    pub const EOI: u64 = 0x0b0;
    pub const LDR: u64 = 0x0d0;
    pub const DFR: u64 = 0x0e0;
    pub const SVR: u64 = 0x0f0;
    pub const ISR_BASE: u64 = 0x100;
    pub const TMR_BASE: u64 = 0x180;
    pub const IRR_BASE: u64 = 0x200;
    pub const ESR: u64 = 0x280;
    pub const ICR_LO: u64 = 0x300;
    pub const ICR_HI: u64 = 0x310;
    pub const LVT_TIMER: u64 = 0x320;
    pub const LVT_THERMAL: u64 = 0x330;
    pub const LVT_PERF: u64 = 0x340;
    pub const LVT_LINT0: u64 = 0x350;
    pub const LVT_LINT1: u64 = 0x360;
    pub const LVT_ERROR: u64 = 0x370;
    pub const TIMER_ICR: u64 = 0x380;
    pub const TIMER_CCR: u64 = 0x390;
    pub const TIMER_DCR: u64 = 0x3e0;
}

/// LVT bit 16: the entry is masked and will not deliver.
pub const LVT_MASKED: u32 = 1 << 16;
/// LVT bits 18:17 select one-shot / periodic / TSC-deadline.
const LVT_TIMER_MODE: u32 = 0b11 << 17;
pub const TIMER_ONE_SHOT: u32 = 0b00 << 17;
pub const TIMER_PERIODIC: u32 = 0b01 << 17;

/// Software-enable bit in the spurious-interrupt vector register.
pub const SVR_ENABLED: u32 = 1 << 8;

/// Nominal APIC timer frequency. The architectural timer counts down at the bus
/// clock divided by the divide configuration; the absolute value only becomes
/// observable once the guest can calibrate it against a PIT or HPET, so this is
/// a round number chosen to make the arithmetic exact: 1 tick == 1 ns at
/// divide-by-1.
pub const APIC_TIMER_HZ: u64 = 1_000_000_000;

/// Decode the divide-configuration register. The encoding is deliberately odd:
/// bits 0,1,3 form the value, and 0b111 means divide by 1.
fn divisor(dcr: u32) -> u64 {
    let v = ((dcr & 0b11) | ((dcr & 0b1000) >> 1)) as u64;
    if v == 0b111 {
        1
    } else {
        2u64 << v
    }
}

#[derive(Debug)]
pub struct Lapic {
    /// The register page, dword-indexed. Registers not given explicit behaviour
    /// below still read back what was written, which is what a guest probing
    /// the APIC expects.
    regs: [u32; (LAPIC_SIZE / 4) as usize],
    /// In-service vectors, one bit each, awaiting EOI.
    isr: [u32; 8],
    /// Host time at which the timer next fires.
    deadline_ns: Option<u64>,
    /// Host time the current countdown began, so CURRENT_COUNT can be derived.
    started_ns: u64,
    /// Where delivered vectors go.
    irq: IrqLine,
}

impl Lapic {
    pub fn new(irq: IrqLine) -> Self {
        let mut l = Lapic {
            regs: [0; (LAPIC_SIZE / 4) as usize],
            isr: [0; 8],
            deadline_ns: None,
            started_ns: 0,
            irq,
        };
        // Reset values. Version 0x14 with 6 LVT entries is what a modern
        // integrated APIC reports; all LVTs come up masked.
        l.set(reg::VERSION, 0x0005_0014);
        l.set(reg::SVR, 0xff);
        for lvt in [
            reg::LVT_TIMER,
            reg::LVT_THERMAL,
            reg::LVT_PERF,
            reg::LVT_LINT0,
            reg::LVT_LINT1,
            reg::LVT_ERROR,
        ] {
            l.set(lvt, LVT_MASKED);
        }
        l.set(reg::DFR, 0xffff_ffff);
        l
    }

    #[inline]
    fn get(&self, off: u64) -> u32 {
        self.regs[(off / 4) as usize]
    }
    #[inline]
    fn set(&mut self, off: u64, v: u32) {
        self.regs[(off / 4) as usize] = v;
    }

    /// True once the guest has set the software-enable bit in the SVR.
    pub fn enabled(&self) -> bool {
        self.get(reg::SVR) & SVR_ENABLED != 0
    }

    /// Servicing a guest read. `off` is the offset within the LAPIC page.
    ///
    /// The architecture requires naturally-aligned 32-bit accesses; anything
    /// else reads as zero rather than being silently widened.
    pub fn read(&mut self, off: u64, size: u8, now_ns: u64) -> u64 {
        if size != 4 || off % 4 != 0 || off >= LAPIC_SIZE {
            return 0;
        }
        match off {
            reg::TIMER_CCR => self.current_count(now_ns) as u64,
            reg::PPR => self.ppr() as u64,
            // Reading the EOI register is undefined; return 0 rather than
            // pretending it has state.
            reg::EOI => 0,
            o if (reg::ISR_BASE..reg::ISR_BASE + 0x80).contains(&o) => {
                self.isr[((o - reg::ISR_BASE) / 16) as usize] as u64
            }
            _ => self.get(off) as u64,
        }
    }

    /// Servicing a guest write.
    pub fn write(&mut self, off: u64, size: u8, value: u64, now_ns: u64) {
        if size != 4 || off % 4 != 0 || off >= LAPIC_SIZE {
            return;
        }
        let v = value as u32;
        match off {
            reg::EOI => self.eoi(),
            reg::TIMER_ICR => {
                self.set(reg::TIMER_ICR, v);
                self.arm(now_ns);
            }
            reg::TIMER_DCR => {
                self.set(reg::TIMER_DCR, v);
                self.arm(now_ns);
            }
            reg::LVT_TIMER => {
                self.set(reg::LVT_TIMER, v);
                // Changing the mode restarts the countdown, as re-arming does.
                self.arm(now_ns);
            }
            // Read-only registers: ignore writes rather than corrupting state.
            reg::VERSION | reg::PPR | reg::TIMER_CCR => {}
            o if (reg::ISR_BASE..reg::IRR_BASE + 0x80).contains(&o) => {}
            _ => self.set(off, v),
        }
    }

    /// Remaining countdown, derived from elapsed time rather than stored, so it
    /// stays correct however coarsely the clock is sampled.
    fn current_count(&self, now_ns: u64) -> u32 {
        let Some(deadline) = self.deadline_ns else { return 0 };
        if now_ns >= deadline {
            return 0;
        }
        let ns_left = deadline - now_ns;
        let per_tick = divisor(self.get(reg::TIMER_DCR)) * 1_000_000_000 / APIC_TIMER_HZ;
        (ns_left / per_tick.max(1)) as u32
    }

    /// (Re)start the countdown from the current INITIAL_COUNT.
    fn arm(&mut self, now_ns: u64) {
        let initial = self.get(reg::TIMER_ICR) as u64;
        // Writing 0 to the initial count stops the timer, per the SDM.
        if initial == 0 {
            self.deadline_ns = None;
            return;
        }
        let per_tick = divisor(self.get(reg::TIMER_DCR)) * 1_000_000_000 / APIC_TIMER_HZ;
        self.started_ns = now_ns;
        self.deadline_ns = Some(now_ns + initial * per_tick.max(1));
    }

    /// Advance the clock. Returns the vector raised, if the timer fired.
    ///
    /// The VMM calls this from its run loop or a timer thread; a raised vector
    /// lands on the shared [`IrqLine`], so the vCPU picks it up at its next
    /// delivery point.
    pub fn tick(&mut self, now_ns: u64) -> Option<u8> {
        let deadline = self.deadline_ns?;
        if now_ns < deadline {
            return None;
        }
        let lvt = self.get(reg::LVT_TIMER);

        match lvt & LVT_TIMER_MODE {
            TIMER_PERIODIC => self.arm(now_ns),
            // One-shot and TSC-deadline both stop after firing.
            _ => self.deadline_ns = None,
        }

        // A masked or software-disabled APIC still counts down; it just does not
        // deliver. Getting this backwards would stop the timer entirely the
        // first time a guest masks it.
        if lvt & LVT_MASKED != 0 || !self.enabled() {
            return None;
        }

        let vector = (lvt & 0xff) as u8;
        self.raise(vector);
        Some(vector)
    }

    /// Mark a vector in-service and hand it to the vCPU.
    fn raise(&mut self, vector: u8) {
        self.isr[vector as usize / 32] |= 1 << (vector % 32);
        self.irq.raise(vector);
    }

    /// End-of-interrupt: clear the highest in-service vector.
    fn eoi(&mut self) {
        if let Some(v) = self.highest_isr() {
            self.isr[v as usize / 32] &= !(1 << (v % 32));
        }
    }

    fn highest_isr(&self) -> Option<u8> {
        for w in (0..8).rev() {
            if self.isr[w] != 0 {
                return Some((w * 32 + (31 - self.isr[w].leading_zeros() as usize)) as u8);
            }
        }
        None
    }

    /// Processor priority: the higher of the task priority and the priority
    /// class of the highest in-service vector.
    fn ppr(&self) -> u32 {
        let tpr = self.get(reg::TPR);
        let isr_prio = self.highest_isr().map(|v| (v as u32) & 0xf0).unwrap_or(0);
        if tpr & 0xf0 >= isr_prio {
            tpr
        } else {
            isr_prio
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lapic() -> (Lapic, IrqLine) {
        let irq = IrqLine::new();
        (Lapic::new(irq.clone()), irq)
    }

    /// Software-enable and arm a periodic/one-shot timer on `vector`.
    fn arm(l: &mut Lapic, vector: u8, mode: u32, count: u32, now: u64) {
        l.write(reg::SVR, 4, (0xff | SVR_ENABLED) as u64, now);
        l.write(reg::TIMER_DCR, 4, 0b1011, now); // divide by 1
        l.write(reg::LVT_TIMER, 4, (vector as u32 | mode) as u64, now);
        l.write(reg::TIMER_ICR, 4, count as u64, now);
    }

    #[test]
    fn divide_configuration_encoding() {
        // The value is bits 0,1,3 -- bit 2 is reserved and must not shift things.
        assert_eq!(divisor(0b1011), 1, "0b111 means divide by 1, not 128");
        assert_eq!(divisor(0b0000), 2);
        assert_eq!(divisor(0b0001), 4);
        assert_eq!(divisor(0b1010), 128);
    }

    #[test]
    fn reset_values_look_like_a_real_apic() {
        let (mut l, _) = lapic();
        assert_eq!(l.read(reg::VERSION, 4, 0) & 0xff, 0x14);
        assert!(!l.enabled(), "the APIC comes up software-disabled");
        for lvt in [reg::LVT_TIMER, reg::LVT_LINT0, reg::LVT_ERROR] {
            assert_eq!(l.read(lvt, 4, 0) as u32 & LVT_MASKED, LVT_MASKED, "LVTs reset masked");
        }
    }

    #[test]
    fn one_shot_timer_fires_once_at_its_deadline() {
        let (mut l, irq) = lapic();
        arm(&mut l, 0x30, TIMER_ONE_SHOT, 1000, 0);

        assert_eq!(l.tick(999), None, "must not fire early");
        assert_eq!(l.tick(1000), Some(0x30));
        assert_eq!(irq.highest(), Some(0x30), "the vector must reach the vCPU");
        assert_eq!(l.tick(5000), None, "one-shot must not repeat");
    }

    #[test]
    fn periodic_timer_reloads() {
        let (mut l, _) = lapic();
        arm(&mut l, 0x40, TIMER_PERIODIC, 100, 0);

        assert_eq!(l.tick(100), Some(0x40));
        assert_eq!(l.tick(150), None, "reloaded, so not yet");
        assert_eq!(l.tick(200), Some(0x40));
        assert_eq!(l.tick(300), Some(0x40));
    }

    #[test]
    fn current_count_counts_down_and_honours_the_divisor() {
        let (mut l, _) = lapic();
        arm(&mut l, 0x30, TIMER_ONE_SHOT, 1000, 0);
        assert_eq!(l.read(reg::TIMER_CCR, 4, 0), 1000);
        assert_eq!(l.read(reg::TIMER_CCR, 4, 400), 600);
        assert_eq!(l.read(reg::TIMER_CCR, 4, 1000), 0);

        // Divide by 4 makes each tick four times longer.
        l.write(reg::TIMER_DCR, 4, 0b0001, 0);
        l.write(reg::TIMER_ICR, 4, 100, 0);
        assert_eq!(l.read(reg::TIMER_CCR, 4, 200), 50);
        assert_eq!(l.tick(399), None);
        assert_eq!(l.tick(400), Some(0x30));
    }

    #[test]
    fn writing_zero_to_the_initial_count_stops_the_timer() {
        let (mut l, _) = lapic();
        arm(&mut l, 0x30, TIMER_PERIODIC, 100, 0);
        l.write(reg::TIMER_ICR, 4, 0, 50);
        assert_eq!(l.tick(10_000), None, "a zero initial count disarms");
        assert_eq!(l.read(reg::TIMER_CCR, 4, 10_000), 0);
    }

    #[test]
    fn a_masked_or_disabled_apic_still_counts_but_does_not_deliver() {
        let (mut l, irq) = lapic();
        arm(&mut l, 0x30, TIMER_PERIODIC, 100, 0);
        l.write(reg::LVT_TIMER, 4, (0x30 | TIMER_PERIODIC | LVT_MASKED) as u64, 0);

        assert_eq!(l.tick(100), None, "masked: no delivery");
        assert!(irq.highest().is_none());
        // ...but the countdown kept running, so unmasking resumes normally
        // rather than the timer being dead forever.
        l.write(reg::LVT_TIMER, 4, (0x30 | TIMER_PERIODIC) as u64, 100);
        assert_eq!(l.tick(200), Some(0x30));

        // Software-disabling via the SVR also suppresses delivery.
        l.write(reg::SVR, 4, 0xff, 200);
        assert_eq!(l.tick(300), None);
    }

    #[test]
    fn eoi_clears_the_highest_in_service_vector() {
        let (mut l, _) = lapic();
        arm(&mut l, 0x30, TIMER_ONE_SHOT, 10, 0);
        l.tick(10);
        assert_eq!(l.highest_isr(), Some(0x30));
        assert_eq!(l.read(reg::ISR_BASE + 16, 4, 0), 1 << 16, "vector 0x30 is ISR word 1 bit 16");

        l.write(reg::EOI, 4, 0, 0);
        assert_eq!(l.highest_isr(), None);
        assert_eq!(l.read(reg::ISR_BASE + 16, 4, 0), 0);
    }

    #[test]
    fn processor_priority_tracks_tpr_and_in_service() {
        let (mut l, _) = lapic();
        assert_eq!(l.read(reg::PPR, 4, 0), 0);

        arm(&mut l, 0x30, TIMER_ONE_SHOT, 10, 0);
        l.tick(10);
        assert_eq!(l.read(reg::PPR, 4, 0), 0x30, "in-service raises PPR to its class");

        l.write(reg::TPR, 4, 0x50, 0);
        assert_eq!(l.read(reg::PPR, 4, 0), 0x50, "a higher task priority wins");
    }

    #[test]
    fn misaligned_and_wrong_width_accesses_are_refused() {
        let (mut l, _) = lapic();
        l.write(reg::TPR, 4, 0x40, 0);
        assert_eq!(l.read(reg::TPR, 4, 0), 0x40);
        // The architecture requires aligned 32-bit access.
        assert_eq!(l.read(reg::TPR, 8, 0), 0);
        assert_eq!(l.read(reg::TPR + 1, 4, 0), 0);
        l.write(reg::TPR, 1, 0xff, 0);
        assert_eq!(l.read(reg::TPR, 4, 0), 0x40, "a byte write must not land");
    }

    #[test]
    fn read_only_registers_ignore_writes() {
        let (mut l, _) = lapic();
        let v = l.read(reg::VERSION, 4, 0);
        l.write(reg::VERSION, 4, 0xdead_beef, 0);
        assert_eq!(l.read(reg::VERSION, 4, 0), v);
    }
}
