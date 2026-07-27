//! Intel 8254 programmable interval timer.
//!
//! This is the device Linux calibrates everything else against, which is why it
//! comes before the IOAPIC. `pit_calibrate_tsc()` programs channel 2 in mode 0,
//! gates it via port `0x61`, and polls bit 5 of that port for the output to go
//! high while counting TSC cycles.
//!
//! # Why the counters derive from real time
//!
//! Guest `rdtsc` executes **natively** and returns the host TSC (see DESIGN.md:
//! it is not offset yet). So for calibration to arrive at a truthful number, the
//! PIT has to advance in real host time at the true 1.193182 MHz. Counters are
//! therefore computed from the elapsed nanoseconds at the moment the guest reads
//! them, rather than being stepped by a tick. That also means an infrequently
//! polled PIT is still correct -- there is no drift to accumulate.
//!
//! # Scope
//!
//! Modes 0 (interrupt on terminal count) and 2/3 (rate generator / square wave)
//! are implemented, which is what Linux uses for one-shot calibration and for
//! the periodic tick. Modes 1, 4 and 5 are accepted and counted like mode 0
//! rather than being silently treated as something they are not. BCD counting is
//! not implemented; Linux never asks for it.

/// The 8254's input clock: 1.193182 MHz, i.e. 3579545/3 Hz.
pub const PIT_HZ: u64 = 1_193_182;

pub const PORT_CH0: u16 = 0x40;
pub const PORT_CH2: u16 = 0x42;
pub const PORT_CMD: u16 = 0x43;
/// NMI status and control. Bit 0 gates channel 2, bit 5 reports its output.
pub const PORT_CTRL: u16 = 0x61;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    Latch,
    LoOnly,
    HiOnly,
    LoHi,
}

impl Access {
    fn from_bits(b: u8) -> Access {
        match b {
            0 => Access::Latch,
            1 => Access::LoOnly,
            2 => Access::HiOnly,
            _ => Access::LoHi,
        }
    }
}

#[derive(Debug)]
struct Channel {
    /// Programmed reload value. Zero means 65536, as on the real device.
    reload: u16,
    access: Access,
    mode: u8,
    /// Host time the current countdown started.
    start_ns: u64,
    /// Set once a full reload value has been written.
    armed: bool,
    /// Channel 2's gate, driven by port 0x61 bit 0. Channels 0 and 1 are always
    /// gated on.
    gate: bool,
    /// Value frozen by a latch command, consumed by the next read(s).
    latched: Option<u16>,
    /// LoHi access alternates between bytes; these track which comes next.
    write_hi_next: bool,
    read_hi_next: bool,
    /// Partial low byte of a LoHi write.
    pending_lo: u8,
    /// Index of the last period for which an interrupt was reported.
    last_period: u64,
}

impl Default for Channel {
    fn default() -> Self {
        Channel {
            reload: 0,
            access: Access::LoHi,
            mode: 0,
            start_ns: 0,
            armed: false,
            gate: true,
            latched: None,
            write_hi_next: false,
            read_hi_next: false,
            pending_lo: 0,
            last_period: 0,
        }
    }
}

impl Channel {
    /// Reload value in ticks, resolving the zero-means-65536 convention.
    fn reload_ticks(&self) -> u64 {
        if self.reload == 0 {
            65536
        } else {
            self.reload as u64
        }
    }

    /// Ticks elapsed since the countdown started.
    fn elapsed(&self, now_ns: u64) -> u64 {
        if !self.armed || !self.gate || now_ns <= self.start_ns {
            return 0;
        }
        // u128 because ns * 1.19e6 overflows u64 after a few hours.
        ((now_ns - self.start_ns) as u128 * PIT_HZ as u128 / 1_000_000_000) as u64
    }

    /// The value a guest read would see right now.
    fn count(&self, now_ns: u64) -> u16 {
        let reload = self.reload_ticks();
        let elapsed = self.elapsed(now_ns);
        match self.mode {
            // Rate generator / square wave: wraps and reloads forever.
            2 | 3 => (reload - (elapsed % reload)) as u16,
            // Everything else counts down once and stops at zero.
            _ => {
                if elapsed >= reload {
                    0
                } else {
                    (reload - elapsed) as u16
                }
            }
        }
    }

    /// Mode 0's OUT line: low while counting, high once it hits terminal count.
    /// This is the bit `pit_calibrate_tsc` polls through port 0x61.
    fn output_high(&self, now_ns: u64) -> bool {
        match self.mode {
            2 | 3 => self.elapsed(now_ns) % self.reload_ticks() == 0,
            _ => self.armed && self.elapsed(now_ns) >= self.reload_ticks(),
        }
    }

    fn restart(&mut self, now_ns: u64) {
        self.start_ns = now_ns;
        self.armed = true;
        self.last_period = 0;
    }
}

/// The three-channel 8254, plus the port 0x61 control latch.
#[derive(Debug)]
pub struct Pit {
    ch: [Channel; 3],
    /// Port 0x61 bits the guest wrote (gate and speaker enable).
    ctrl: u8,
}

impl Default for Pit {
    fn default() -> Self {
        Self::new()
    }
}

impl Pit {
    pub fn new() -> Pit {
        let mut p = Pit { ch: Default::default(), ctrl: 0 };
        // Channel 2's gate starts low; the others are hard-wired high.
        p.ch[2].gate = false;
        p
    }

    /// True if this device owns `port`.
    pub fn claims(port: u16) -> bool {
        (PORT_CH0..=PORT_CMD).contains(&port) || port == PORT_CTRL
    }

    pub fn read(&mut self, port: u16, now_ns: u64) -> u8 {
        match port {
            PORT_CTRL => {
                // Bit 5 mirrors channel 2's output, which is what the TSC
                // calibration loop spins on.
                let out = if self.ch[2].output_high(now_ns) { 0x20 } else { 0 };
                (self.ctrl & 0x0f) | out
            }
            PORT_CH0..=PORT_CH2 => {
                let idx = (port - PORT_CH0) as usize;
                let value = self.ch[idx].latched.unwrap_or_else(|| self.ch[idx].count(now_ns));
                let ch = &mut self.ch[idx];
                match ch.access {
                    Access::LoOnly => {
                        ch.latched = None;
                        value as u8
                    }
                    Access::HiOnly => {
                        ch.latched = None;
                        (value >> 8) as u8
                    }
                    // A latched value is only released after both halves have
                    // been read; releasing it early would let the second byte
                    // come from a different instant than the first.
                    Access::LoHi | Access::Latch => {
                        if ch.read_hi_next {
                            ch.read_hi_next = false;
                            ch.latched = None;
                            (value >> 8) as u8
                        } else {
                            ch.read_hi_next = true;
                            value as u8
                        }
                    }
                }
            }
            // The command register is write-only; reads float.
            _ => 0xff,
        }
    }

    pub fn write(&mut self, port: u16, value: u8, now_ns: u64) {
        match port {
            PORT_CTRL => {
                self.ctrl = value & 0x0f;
                let gate = value & 1 != 0;
                if gate != self.ch[2].gate {
                    self.ch[2].gate = gate;
                    // Raising the gate restarts channel 2, which is exactly how
                    // the calibration loop starts its measurement.
                    if gate {
                        self.ch[2].restart(now_ns);
                    }
                }
            }
            PORT_CMD => self.command(value, now_ns),
            PORT_CH0..=PORT_CH2 => {
                let idx = (port - PORT_CH0) as usize;
                let ch = &mut self.ch[idx];
                match ch.access {
                    Access::LoOnly => {
                        ch.reload = value as u16;
                        ch.restart(now_ns);
                    }
                    Access::HiOnly => {
                        ch.reload = (value as u16) << 8;
                        ch.restart(now_ns);
                    }
                    Access::LoHi | Access::Latch => {
                        if ch.write_hi_next {
                            ch.reload = ((value as u16) << 8) | ch.pending_lo as u16;
                            ch.write_hi_next = false;
                            ch.restart(now_ns);
                        } else {
                            ch.pending_lo = value;
                            ch.write_hi_next = true;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn command(&mut self, value: u8, now_ns: u64) {
        let sel = value >> 6;
        if sel == 3 {
            // Read-back command. Not needed by Linux's boot path; accept it
            // without disturbing any channel rather than misinterpreting it as
            // a channel-3 program.
            return;
        }
        let ch = &mut self.ch[sel as usize];
        let access = Access::from_bits((value >> 4) & 3);
        if access == Access::Latch {
            // Freeze the current count for the next read; mode and reload are
            // untouched.
            ch.latched = Some(ch.count(now_ns));
            ch.read_hi_next = false;
            return;
        }
        ch.access = access;
        ch.mode = (value >> 1) & 7;
        ch.write_hi_next = false;
        ch.read_hi_next = false;
        ch.latched = None;
        // Programming a mode disarms the channel until a reload value arrives.
        ch.armed = false;
    }

    /// How many channel-0 interrupts have come due since the last call.
    ///
    /// Returns at most 1: a real PIC coalesces interrupts that the CPU was too
    /// slow to take, and reporting a backlog would be a lie about how many
    /// distinct edges the guest could have observed.
    pub fn poll_irq0(&mut self, now_ns: u64) -> bool {
        let ch = &mut self.ch[0];
        if !ch.armed {
            return false;
        }
        let reload = ch.reload_ticks();
        let elapsed = ch.elapsed(now_ns);
        match ch.mode {
            2 | 3 => {
                let period = elapsed / reload;
                if period > ch.last_period {
                    ch.last_period = period;
                    return true;
                }
                false
            }
            _ => {
                if elapsed >= reload && ch.last_period == 0 {
                    ch.last_period = 1;
                    return true;
                }
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Nanoseconds for `n` PIT ticks.
    fn ns(n: u64) -> u64 {
        (n as u128 * 1_000_000_000 / PIT_HZ as u128) as u64 + 1
    }

    #[test]
    fn claims_only_its_own_ports() {
        assert!(Pit::claims(0x40) && Pit::claims(0x43) && Pit::claims(0x61));
        assert!(!Pit::claims(0x3f) && !Pit::claims(0x44) && !Pit::claims(0x3f8));
    }

    #[test]
    fn channel0_periodic_counts_down_and_reloads() {
        let mut p = Pit::new();
        // Channel 0, lo/hi, mode 2 -- what Linux programs for the tick.
        p.write(PORT_CMD, 0x34, 0);
        p.write(PORT_CH0, 0xff, 0); // low byte
        p.write(PORT_CH0, 0xff, 0); // high byte -> reload 0xffff

        // Immediately after arming, the count is the full reload.
        assert_eq!(p.read(PORT_CH0, 0), 0xff);
        assert_eq!(p.read(PORT_CH0, 0), 0xff);

        // A quarter of the way through.
        let t = ns(0xffff / 4);
        let lo = p.read(PORT_CH0, t) as u16;
        let hi = p.read(PORT_CH0, t) as u16;
        let count = (hi << 8) | lo;
        assert!(
            (0xbfff - 64..=0xbfff + 64).contains(&count),
            "expected about 0xbfff, got {count:#x}"
        );
    }

    #[test]
    fn zero_reload_means_65536() {
        let mut p = Pit::new();
        p.write(PORT_CMD, 0x34, 0);
        p.write(PORT_CH0, 0, 0);
        p.write(PORT_CH0, 0, 0);
        // After 65535 ticks it should still be counting; after 65536 it wraps.
        assert!(!p.poll_irq0(ns(65_000)));
        assert!(p.poll_irq0(ns(65_536)));
    }

    #[test]
    fn periodic_channel0_fires_once_per_period() {
        let mut p = Pit::new();
        p.write(PORT_CMD, 0x34, 0); // ch0, lo/hi, mode 2
        p.write(PORT_CH0, 100, 0);
        p.write(PORT_CH0, 0, 0); // reload = 100

        assert!(!p.poll_irq0(ns(99) - 1), "must not fire early");
        assert!(p.poll_irq0(ns(100)));
        assert!(!p.poll_irq0(ns(150)), "already reported this period");
        assert!(p.poll_irq0(ns(200)));

        // Missed ticks coalesce into one edge rather than a backlog.
        assert!(p.poll_irq0(ns(1000)));
        assert!(!p.poll_irq0(ns(1000)));
    }

    #[test]
    fn one_shot_channel0_fires_exactly_once() {
        let mut p = Pit::new();
        p.write(PORT_CMD, 0x30, 0); // ch0, lo/hi, mode 0
        p.write(PORT_CH0, 50, 0);
        p.write(PORT_CH0, 0, 0);

        assert!(!p.poll_irq0(ns(49) - 1));
        assert!(p.poll_irq0(ns(50)));
        assert!(!p.poll_irq0(ns(5000)), "mode 0 must not repeat");
    }

    #[test]
    fn latching_freezes_a_consistent_pair_of_bytes() {
        let mut p = Pit::new();
        p.write(PORT_CMD, 0x34, 0);
        p.write(PORT_CH0, 0x00, 0);
        p.write(PORT_CH0, 0x80, 0); // reload 0x8000

        // Latch at t=0, then read both halves much later. Both bytes must come
        // from the latched instant, not from a counter that moved in between.
        p.write(PORT_CMD, 0x00, 0); // latch channel 0
        let lo = p.read(PORT_CH0, ns(10_000)) as u16;
        let hi = p.read(PORT_CH0, ns(20_000)) as u16;
        assert_eq!((hi << 8) | lo, 0x8000, "the latched value must not drift");

        // After the pair is consumed, reads go back to the live counter.
        let lo = p.read(PORT_CH0, ns(0x4000)) as u16;
        let hi = p.read(PORT_CH0, ns(0x4000)) as u16;
        assert!((hi << 8) | lo < 0x8000, "subsequent reads must be live");
    }

    // --- the calibration path -------------------------------------------------

    #[test]
    fn channel2_gate_and_output_drive_tsc_calibration() {
        // This mirrors what pit_calibrate_tsc() actually does.
        let mut p = Pit::new();

        // Gate low, speaker off.
        p.write(PORT_CTRL, 0x00, 0);
        // Channel 2, lo/hi, mode 0, binary.
        p.write(PORT_CMD, 0xb0, 0);
        p.write(PORT_CH2, (11932 & 0xff) as u8, 0); // ~10ms worth of ticks
        p.write(PORT_CH2, (11932 >> 8) as u8, 0);
        // Gate high: the measurement starts here.
        p.write(PORT_CTRL, 0x01, 0);

        assert_eq!(p.read(PORT_CTRL, 0) & 0x20, 0, "output starts low");
        assert_eq!(p.read(PORT_CTRL, ns(11_000)) & 0x20, 0, "still counting");
        assert_eq!(
            p.read(PORT_CTRL, ns(11_932)) & 0x20,
            0x20,
            "output must go high at terminal count -- this is the bit the \
             calibration loop spins on"
        );
    }

    #[test]
    fn channel2_does_not_count_while_its_gate_is_low() {
        let mut p = Pit::new();
        p.write(PORT_CTRL, 0x00, 0); // gate low
        p.write(PORT_CMD, 0xb0, 0);
        p.write(PORT_CH2, 100, 0);
        p.write(PORT_CH2, 0, 0);

        // A long time passes with the gate low.
        assert_eq!(p.read(PORT_CTRL, ns(100_000)) & 0x20, 0, "gated off: no progress");

        // Raising the gate restarts the count from that moment.
        p.write(PORT_CTRL, 0x01, ns(100_000));
        assert_eq!(p.read(PORT_CTRL, ns(100_050)) & 0x20, 0);
        assert_eq!(p.read(PORT_CTRL, ns(100_101)) & 0x20, 0x20);
    }

    #[test]
    fn the_calibration_period_is_truthful_in_real_time() {
        // The whole point: a 10ms program must take 10ms of host time, or the
        // guest's TSC calibration -- which reads the *real* TSC -- is wrong.
        let mut p = Pit::new();
        p.write(PORT_CTRL, 0x00, 0);
        p.write(PORT_CMD, 0xb0, 0);
        let latch = PIT_HZ / 100; // 10 ms
        p.write(PORT_CH2, (latch & 0xff) as u8, 0);
        p.write(PORT_CH2, (latch >> 8) as u8, 0);
        p.write(PORT_CTRL, 0x01, 0);

        let ten_ms = 10_000_000u64;
        assert_eq!(p.read(PORT_CTRL, ten_ms - 100_000) & 0x20, 0, "not yet at 9.9ms");
        assert_eq!(p.read(PORT_CTRL, ten_ms + 100_000) & 0x20, 0x20, "done by 10.1ms");
    }

    #[test]
    fn command_register_reads_do_not_disturb_state() {
        let mut p = Pit::new();
        p.write(PORT_CMD, 0x34, 0);
        p.write(PORT_CH0, 100, 0);
        p.write(PORT_CH0, 0, 0);
        assert_eq!(p.read(PORT_CMD, 0), 0xff, "write-only register floats");
        assert!(p.poll_irq0(ns(100)), "the channel kept running");
    }
}
