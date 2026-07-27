//! Decoder for the *trapping* subset of x86-64.
//!
//! This is the payoff of direct execution. A software emulator has to decode all
//! ~1500 x86 instructions; we only decode the ones the CPU refuses to run in
//! ring 3. Everything else -- arithmetic, loads, stores, branches, SSE, AVX --
//! executes as real instructions on the real CPU and never reaches this file.
//!
//! Faulting instructions are reported by SIGSEGV with RIP pointing *at* the
//! instruction, so we must decode it to know both its semantics and its length.

/// Which control/debug register an access targets.
pub type RegNum = u8;

/// A decoded memory operand: `disp(base, index, scale)`, or RIP-relative.
///
/// Needed for `lgdt`/`lidt`, which are the one case where we cannot get the
/// effective address from the CPU: they raise #GP at CPL 3 *before* touching
/// memory, so `siginfo.si_addr` is empty and the address has to be computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MemOperand {
    pub base: Option<RegNum>,
    pub index: Option<RegNum>,
    pub scale: u8,
    pub disp: i32,
    /// `mod=00, rm=101`: the displacement is relative to the *end* of the
    /// instruction, not to any register.
    pub rip_relative: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Insn {
    Hlt,
    /// `in` from a port into AL/AX/EAX.
    In { port: Port, size: u8 },
    /// `out` to a port from AL/AX/EAX.
    Out { port: Port, size: u8 },
    MovFromCr { cr: RegNum, gpr: RegNum },
    MovToCr { cr: RegNum, gpr: RegNum },
    MovFromDr { dr: RegNum, gpr: RegNum },
    /// `mov Sreg, r/m16` -- loading a segment selector. Traps at CPL 3 because
    /// the guest's selector means nothing in the host's GDT.
    MovToSeg { sreg: RegNum, gpr: RegNum },
    /// `mov r/m16, Sreg`.
    MovFromSeg { sreg: RegNum, gpr: RegNum },
    MovToDr { dr: RegNum, gpr: RegNum },
    Rdmsr,
    Wrmsr,
    Rdtsc,
    Rdtscp,
    Cpuid,
    /// Extended control register access. Only reached when CPUID advertises
    /// XSAVE, which kvmu deliberately does not -- kept so an unexpected use is
    /// emulated rather than fatal.
    Xgetbv,
    Xsetbv,
    /// `clac` -- clear RFLAGS.AC, ending a SMAP-permitted user access.
    Clac,
    /// `stac` -- set RFLAGS.AC, permitting a supervisor access to a user page.
    Stac,
    /// `ud2`. Not an instruction we fail to understand -- it is one whose whole
    /// purpose is to raise #UD, and Linux's `WARN()` relies on the handler
    /// decoding a bug-table entry and *continuing*.
    Ud2,
    Cli,
    Sti,
    Swapgs,
    Wbinvd,
    Invd,
    /// Descriptor-table loads/stores and `invlpg` share the 0f 01 opcode map.
    /// The guest's own IDT has to be honoured or it cannot handle its own page
    /// faults, which is how Linux builds its early page tables.
    Lgdt(MemOperand),
    Lidt(MemOperand),
    Sgdt,
    Sidt,
    Lmsw,
    Smsw,
    /// `invlpg <mem>` -- carries the effective address, which the shadow MMU
    /// needs in order to drop exactly that page.
    Invlpg(MemOperand),
    /// `ltr r/m16`, register form. The selector names a TSS descriptor in the
    /// GDT, and the TSS is where RSP0 lives -- which is the stack an interrupt
    /// taken in guest ring 3 has to switch to.
    LtrReg(RegNum),
    Ltr,
    Lldt,
    Str,
    Sldt,
    Iret,
    /// Far return. `startup_64` uses `lretq` to reload CS from its own GDT, so
    /// this is on the very first path a guest kernel takes. `size` is the
    /// operand size in bytes: 8 with REX.W, else 4.
    Lret { size: u8 },
    Sysret,
    /// Decoded successfully but not something we intercept; the caller should
    /// treat this as a genuine guest fault rather than a privileged op.
    NotPrivileged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Port {
    /// Encoded as an 8-bit immediate.
    Imm(u8),
    /// Taken from DX at execution time.
    Dx,
}

#[derive(Debug, Clone, Copy)]
pub struct Decoded {
    pub insn: Insn,
    /// Total instruction length including prefixes, so the trap handler can
    /// advance RIP past it.
    pub len: usize,
}

#[derive(Debug, Clone, Copy, Default)]
struct Prefixes {
    opsize: bool, // 0x66
    rex: u8,      // 0x40..0x4f, 0 if absent
    rep: bool,    // 0xf3
    repne: bool,  // 0xf2
}

impl Prefixes {
    #[inline]
    fn rex_r(&self) -> u8 {
        (self.rex >> 2) & 1
    }
    #[inline]
    fn rex_b(&self) -> u8 {
        self.rex & 1
    }
    #[inline]
    fn rex_w(&self) -> bool {
        self.rex & 8 != 0
    }
    /// Default operand size: 8 with REX.W, 2 with a 0x66 prefix, else 4.
    #[inline]
    fn opnd_size(&self) -> u8 {
        if self.rex_w() {
            8
        } else if self.opsize {
            2
        } else {
            4
        }
    }
}

/// Consume legacy prefixes and at most one REX, returning them and the offset of
/// the opcode.
fn parse_prefixes(code: &[u8]) -> Option<(Prefixes, usize)> {
    let mut i = 0usize;
    let mut p = Prefixes::default();
    loop {
        let b = *code.get(i)?;
        match b {
            0x66 => {
                p.opsize = true;
                i += 1;
            }
            0xf3 => {
                p.rep = true;
                i += 1;
            }
            0xf2 => {
                p.repne = true;
                i += 1;
            }
            // Segment overrides and address-size: irrelevant to the opcodes we
            // intercept, but must be counted toward the length.
            0x2e | 0x36 | 0x3e | 0x26 | 0x64 | 0x65 | 0x67 => i += 1,
            0x40..=0x4f => {
                p.rex = b;
                i += 1;
                break; // REX must be last before the opcode
            }
            _ => break,
        }
    }
    Some((p, i))
}

/// Operand size for `in`/`out`: 1 byte for the byte forms, otherwise 2 with a
/// 0x66 prefix and 4 without. Port I/O is never 8 bytes wide.
#[inline]
fn io_size(byte_form: bool, p: &Prefixes) -> u8 {
    if byte_form {
        1
    } else if p.opsize {
        2
    } else {
        4
    }
}

/// Decode one instruction at `code`.
///
/// Returns `None` when the bytes don't form an instruction we recognise, which
/// the caller must treat as a real fault rather than silently skipping.
pub fn decode(code: &[u8]) -> Option<Decoded> {
    let (p, mut i) = parse_prefixes(code)?;

    let op = *code.get(i)?;
    i += 1;

    let simple = |insn: Insn, len: usize| Some(Decoded { insn, len });

    match op {
        0xf4 => simple(Insn::Hlt, i),
        0xfa => simple(Insn::Cli, i),
        0xfb => simple(Insn::Sti, i),
        0xcf => simple(Insn::Iret, i),
        0xcb => simple(Insn::Lret { size: if p.rex_w() { 8 } else { 4 } }, i),
        0x9d => simple(Insn::NotPrivileged, i), // popfq: only traps via other means

        // in/out with an 8-bit immediate port
        0xe4 => simple(
            Insn::In { port: Port::Imm(*code.get(i)?), size: io_size(true, &p) },
            i + 1,
        ),
        0xe5 => simple(
            Insn::In { port: Port::Imm(*code.get(i)?), size: io_size(false, &p) },
            i + 1,
        ),
        0xe6 => simple(
            Insn::Out { port: Port::Imm(*code.get(i)?), size: io_size(true, &p) },
            i + 1,
        ),
        0xe7 => simple(
            Insn::Out { port: Port::Imm(*code.get(i)?), size: io_size(false, &p) },
            i + 1,
        ),
        // in/out with the port in DX
        0xec => simple(Insn::In { port: Port::Dx, size: io_size(true, &p) }, i),
        0xed => simple(Insn::In { port: Port::Dx, size: io_size(false, &p) }, i),
        0xee => simple(Insn::Out { port: Port::Dx, size: io_size(true, &p) }, i),
        0xef => simple(Insn::Out { port: Port::Dx, size: io_size(false, &p) }, i),

        // Segment register moves. The guest reloads DS/ES/SS right after its
        // own `lgdt`, and in 64-bit mode those segments have no base, so this is
        // exactly emulable: record the selector and move on.
        0x8e | 0x8c => {
            let modrm = *code.get(i)?;
            let sreg = (modrm >> 3) & 7;
            let gpr = (modrm & 7) | (p.rex_b() << 3);
            let len = if modrm >> 6 == 3 { i + 1 } else { i + modrm_len(code, i)? };
            let insn = if op == 0x8e {
                Insn::MovToSeg { sreg, gpr }
            } else {
                Insn::MovFromSeg { sreg, gpr }
            };
            simple(insn, len)
        }

        0x0f => {
            let op2 = *code.get(i)?;
            i += 1;
            match op2 {
                0x0b => simple(Insn::Ud2, i),
                0x05 => simple(Insn::NotPrivileged, i), // syscall: handled via SUD
                0x07 => simple(Insn::Sysret, i),
                0x08 => simple(Insn::Invd, i),
                0x09 => simple(Insn::Wbinvd, i),
                0x30 => simple(Insn::Wrmsr, i),
                0x31 => simple(Insn::Rdtsc, i),
                0x32 => simple(Insn::Rdmsr, i),
                0xa2 => simple(Insn::Cpuid, i),

                // MOV to/from CR and DR. The ModRM byte is always register-direct
                // (mod=11); reg selects the control register, rm the GPR. REX.R
                // extends the control-register number (giving CR8), REX.B the GPR.
                0x20 | 0x21 | 0x22 | 0x23 => {
                    let modrm = *code.get(i)?;
                    i += 1;
                    let ctl = ((modrm >> 3) & 7) | (p.rex_r() << 3);
                    let gpr = (modrm & 7) | (p.rex_b() << 3);
                    let insn = match op2 {
                        0x20 => Insn::MovFromCr { cr: ctl, gpr },
                        0x22 => Insn::MovToCr { cr: ctl, gpr },
                        0x21 => Insn::MovFromDr { dr: ctl, gpr },
                        _ => Insn::MovToDr { dr: ctl, gpr },
                    };
                    simple(insn, i)
                }

                // Group 7 plus the 0f 01 one-byte forms (swapgs, rdtscp, ...).
                0x01 => {
                    let modrm = *code.get(i)?;
                    let mod_ = modrm >> 6;
                    let reg = (modrm >> 3) & 7;
                    let rm = modrm & 7;
                    if mod_ == 3 {
                        // Register-direct forms are individually encoded opcodes.
                        let insn = match (reg, rm) {
                            (7, 0) => Insn::Swapgs,
                            (7, 1) => Insn::Rdtscp,
                            (2, 0) => Insn::Xgetbv,
                            (2, 1) => Insn::Xsetbv,
                            (1, 2) => Insn::Clac,
                            (1, 3) => Insn::Stac,
                            (4, _) => Insn::Smsw,
                            (6, _) => Insn::Lmsw,
                            _ => return simple(Insn::NotPrivileged, i + 1),
                        };
                        simple(insn, i + 1)
                    } else {
                        // Memory forms: lgdt/lidt/sgdt/sidt/invlpg. We need the
                        // full ModRM+SIB+disp length to step over them.
                        let len = i + modrm_len(code, i)?;
                        let ea = decode_ea(code, i, &p)?;
                        let insn = match reg {
                            0 => Insn::Sgdt,
                            1 => Insn::Sidt,
                            2 => Insn::Lgdt(ea),
                            3 => Insn::Lidt(ea),
                            4 => Insn::Smsw,
                            6 => Insn::Lmsw,
                            7 => Insn::Invlpg(ea),
                            _ => Insn::NotPrivileged,
                        };
                        simple(insn, len)
                    }
                }

                // Group 0: lldt/ltr/sldt/str
                0x00 => {
                    let modrm = *code.get(i)?;
                    let reg = (modrm >> 3) & 7;
                    let len = if modrm >> 6 == 3 { i + 1 } else { i + modrm_len(code, i)? };
                    let insn = match reg {
                        0 => Insn::Sldt,
                        1 => Insn::Str,
                        2 => Insn::Lldt,
                        // Linux always uses the register form (`ltr %w0`); the
                        // memory form stays a no-op rather than being guessed at.
                        3 if modrm >> 6 == 3 => Insn::LtrReg((modrm & 7) | (p.rex_b() << 3)),
                        3 => Insn::Ltr,
                        _ => Insn::NotPrivileged,
                    };
                    simple(insn, len)
                }

                _ => None,
            }
        }
        _ => None,
    }
}

/// A memory access that has to be emulated because it landed on MMIO rather
/// than RAM.
///
/// Note what is *absent*: the effective address. The CPU already computed it and
/// handed it to us in `siginfo.si_addr`, so none of ModRM's addressing modes
/// need interpreting -- only enough of the encoding to recover the width, the
/// direction, and which register the value comes from or goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemAccess {
    /// True for a store to memory, false for a load.
    pub write: bool,
    /// Bytes touched in memory: 1, 2, 4 or 8.
    pub size: u8,
    /// Destination GPR for a load, source GPR for a register store. Meaningless
    /// when `imm` is set.
    pub reg: RegNum,
    /// Source value for the immediate store forms (`mov r/m, imm`).
    pub imm: Option<u64>,
    /// Width of the register written back on a load. 4 means the result is
    /// zero-extended to 64 bits, as every 32-bit write on x86-64 is.
    pub dst_size: u8,
    /// `movsx`/`movsxd`: the loaded value is sign-extended, not zero-extended.
    pub sign_extend: bool,
    /// Total instruction length, so RIP can be advanced past it.
    pub len: usize,
}

fn read_imm(code: &[u8], at: usize, n: usize) -> Option<u64> {
    let mut v = 0u64;
    for k in 0..n {
        v |= (*code.get(at + k)? as u64) << (8 * k);
    }
    Some(v)
}

/// Decode a memory-referencing instruction well enough to emulate an MMIO
/// access.
///
/// Deliberately narrow: `mov` in its register and immediate forms, plus
/// `movzx`/`movsx`/`movsxd`. That is what Linux's `readb`/`readl`/`writeb`/...
/// accessors compile to, and it is what virtio-mmio needs. Anything else returns
/// `None` so the caller reports an honest fault rather than guessing at
/// semantics and silently corrupting the guest.
pub fn decode_mem_access(code: &[u8]) -> Option<MemAccess> {
    let (p, mut i) = parse_prefixes(code)?;
    let op = *code.get(i)?;
    i += 1;

    // Every form below must actually reference memory. mod=11 is register-direct
    // and cannot be the instruction that faulted on an MMIO address.
    let memory_modrm = |at: usize| -> Option<(u8, usize)> {
        let modrm = *code.get(at)?;
        if modrm >> 6 == 3 {
            return None;
        }
        Some((modrm, modrm_len(code, at)?))
    };

    match op {
        // 88 /r  mov r/m8, r8      89 /r  mov r/m, r     (stores)
        // 8a /r  mov r8, r/m8      8b /r  mov r, r/m     (loads)
        0x88 | 0x89 | 0x8a | 0x8b => {
            let (modrm, mlen) = memory_modrm(i)?;
            let reg = ((modrm >> 3) & 7) | (p.rex_r() << 3);
            let byte_form = op & 1 == 0;
            let size = if byte_form { 1 } else { p.opnd_size() };
            // Without REX, byte registers 4..7 are AH/CH/DH/BH, which are not
            // the low byte of RSP/RBP/RSI/RDI. Refuse rather than mis-address.
            if byte_form && p.rex == 0 && reg >= 4 {
                return None;
            }
            Some(MemAccess {
                write: op < 0x8a,
                size,
                reg,
                imm: None,
                dst_size: size,
                sign_extend: false,
                len: i + mlen,
            })
        }

        // c6 /0 ib  mov r/m8, imm8     c7 /0 iz  mov r/m, imm32
        0xc6 | 0xc7 => {
            let (modrm, mlen) = memory_modrm(i)?;
            if (modrm >> 3) & 7 != 0 {
                return None; // only /0 is `mov`
            }
            let size = if op == 0xc6 { 1 } else { p.opnd_size() };
            // The 64-bit form still takes imm32 and sign-extends it.
            let imm_len = match size {
                1 => 1,
                2 => 2,
                _ => 4,
            };
            let at = i + mlen;
            let raw = read_imm(code, at, imm_len)?;
            let imm = if size == 8 { raw as u32 as i32 as i64 as u64 } else { raw };
            Some(MemAccess {
                write: true,
                size,
                reg: 0,
                imm: Some(imm),
                dst_size: size,
                sign_extend: false,
                len: at + imm_len,
            })
        }

        // 63 /r  movsxd r64, r/m32
        0x63 => {
            let (modrm, mlen) = memory_modrm(i)?;
            let reg = ((modrm >> 3) & 7) | (p.rex_r() << 3);
            Some(MemAccess {
                write: false,
                size: 4,
                reg,
                imm: None,
                dst_size: p.opnd_size(),
                sign_extend: true,
                len: i + mlen,
            })
        }

        0x0f => {
            let op2 = *code.get(i)?;
            i += 1;
            match op2 {
                // b6/b7 movzx, be/bf movsx, from r/m8 and r/m16 respectively.
                0xb6 | 0xb7 | 0xbe | 0xbf => {
                    let (modrm, mlen) = memory_modrm(i)?;
                    let reg = ((modrm >> 3) & 7) | (p.rex_r() << 3);
                    Some(MemAccess {
                        write: false,
                        size: if op2 & 1 == 0 { 1 } else { 2 },
                        reg,
                        imm: None,
                        dst_size: p.opnd_size(),
                        sign_extend: op2 >= 0xbe,
                        len: i + mlen,
                    })
                }
                _ => None,
            }
        }

        _ => None,
    }
}

/// Decode the memory operand a ModRM byte describes. `at` indexes the ModRM.
///
/// 64-bit addressing only: no address-size override, and `mod=00, rm=101` is
/// RIP-relative rather than absolute.
fn decode_ea(code: &[u8], at: usize, p: &Prefixes) -> Option<MemOperand> {
    let modrm = *code.get(at)?;
    let mod_ = modrm >> 6;
    let rm = modrm & 7;
    if mod_ == 3 {
        return None; // register-direct: no memory operand
    }
    let rex_b = p.rex & 1;
    let rex_x = (p.rex >> 1) & 1;

    let mut op = MemOperand { scale: 1, ..Default::default() };
    let mut next = at + 1;

    if rm == 4 {
        // A SIB byte follows.
        let sib = *code.get(next)?;
        next += 1;
        let idx = ((sib >> 3) & 7) | (rex_x << 3);
        // index==100 with REX.X clear means "no index register".
        if idx != 4 {
            op.index = Some(idx);
            op.scale = 1 << ((sib >> 6) & 3);
        }
        let base = (sib & 7) | (rex_b << 3);
        if sib & 7 == 5 && mod_ == 0 {
            // No base; a 32-bit displacement follows.
            op.disp = read_i32(code, next)?;
            next += 4;
        } else {
            op.base = Some(base);
        }
    } else if mod_ == 0 && rm == 5 {
        op.rip_relative = true;
        op.disp = read_i32(code, next)?;
        next += 4;
    } else {
        op.base = Some(rm | (rex_b << 3));
    }

    match mod_ {
        1 => {
            op.disp = *code.get(next)? as i8 as i32;
        }
        2 => {
            op.disp = read_i32(code, next)?;
        }
        _ => {}
    }
    Some(op)
}

fn read_i32(code: &[u8], at: usize) -> Option<i32> {
    Some(i32::from_le_bytes([
        *code.get(at)?,
        *code.get(at + 1)?,
        *code.get(at + 2)?,
        *code.get(at + 3)?,
    ]))
}

/// Length in bytes of a ModRM byte plus any SIB and displacement that follow it.
/// `at` is the index of the ModRM byte.
fn modrm_len(code: &[u8], at: usize) -> Option<usize> {
    let modrm = *code.get(at)?;
    let mod_ = modrm >> 6;
    let rm = modrm & 7;
    let mut n = 1usize; // the ModRM byte

    // In 64-bit mode mod=00,rm=101 is RIP-relative with a 4-byte displacement.
    if mod_ == 0 && rm == 5 {
        return Some(n + 4);
    }
    if rm == 4 && mod_ != 3 {
        let sib = *code.get(at + 1)?;
        n += 1;
        // A base of 101 with mod=00 means a 4-byte absolute displacement.
        if mod_ == 0 && (sib & 7) == 5 {
            return Some(n + 4);
        }
    }
    n += match mod_ {
        0 => 0,
        1 => 1,
        2 => 4,
        _ => 0,
    };
    Some(n)
}

#[cfg(test)]
mod ea_tests {
    use super::*;

    fn ea(code: &[u8]) -> MemOperand {
        match decode(code).expect("decodes").insn {
            Insn::Lidt(m) | Insn::Lgdt(m) => m,
            other => panic!("expected lidt/lgdt, got {other:?}"),
        }
    }

    #[test]
    fn rip_relative_is_measured_from_the_end_of_the_instruction() {
        // 0f 01 1d <disp32> = lidt disp(%rip)
        let m = ea(&[0x0f, 0x01, 0x1d, 0x78, 0x56, 0x34, 0x12]);
        assert!(m.rip_relative);
        assert_eq!(m.disp, 0x1234_5678);
        assert_eq!(m.base, None);
    }

    #[test]
    fn base_register_and_displacements() {
        // 0f 01 18 = lidt (%rax)
        assert_eq!(ea(&[0x0f, 0x01, 0x18]).base, Some(0));
        // 0f 01 5b 10 = lidt 0x10(%rbx)
        let m = ea(&[0x0f, 0x01, 0x5b, 0x10]);
        assert_eq!((m.base, m.disp), (Some(3), 0x10));
        // a negative disp8 must sign-extend
        assert_eq!(ea(&[0x0f, 0x01, 0x5b, 0xf0]).disp, -0x10);
        // 0f 01 9b <disp32> = lidt disp32(%rbx)
        assert_eq!(ea(&[0x0f, 0x01, 0x9b, 0, 1, 0, 0]).disp, 0x100);
    }

    #[test]
    fn sib_scale_index_base() {
        // 0f 01 1c 8b = lidt (%rbx,%rcx,4)
        let m = ea(&[0x0f, 0x01, 0x1c, 0x8b]);
        assert_eq!((m.base, m.index, m.scale), (Some(3), Some(1), 4));
        // index==100 without REX.X means "no index"
        let m = ea(&[0x0f, 0x01, 0x1c, 0x24]);
        assert_eq!((m.base, m.index), (Some(4), None));
        // mod=00 with SIB base==101 means no base, disp32 instead
        let m = ea(&[0x0f, 0x01, 0x1c, 0x25, 0x00, 0x10, 0x00, 0x00]);
        assert_eq!((m.base, m.disp), (None, 0x1000));
    }

    #[test]
    fn rex_extends_base_and_index() {
        // 41 0f 01 18 = lidt (%r8)   -- REX.B
        assert_eq!(ea(&[0x41, 0x0f, 0x01, 0x18]).base, Some(8));
        // 42 0f 01 1c 88 = lidt (%rax,%r9,4)  -- REX.X
        let m = ea(&[0x42, 0x0f, 0x01, 0x1c, 0x88]);
        assert_eq!((m.base, m.index, m.scale), (Some(0), Some(9), 4));
    }
}

#[cfg(test)]
mod mem_access_tests {
    use super::*;

    fn d(code: &[u8]) -> MemAccess {
        decode_mem_access(code).expect("should decode")
    }

    #[test]
    fn mov_loads_and_stores_carry_direction_and_width() {
        // 8b 03        mov (%rbx),%eax        load, 4 bytes, into RAX
        let m = d(&[0x8b, 0x03]);
        assert!(!m.write);
        assert_eq!((m.size, m.reg, m.dst_size, m.len), (4, 0, 4, 2));

        // 48 8b 03     mov (%rbx),%rax        REX.W makes it 8 bytes
        let m = d(&[0x48, 0x8b, 0x03]);
        assert_eq!((m.size, m.dst_size, m.len), (8, 8, 3));

        // 66 8b 03     mov (%rbx),%ax         0x66 makes it 2
        assert_eq!(d(&[0x66, 0x8b, 0x03]).size, 2);

        // 8a 03        mov (%rbx),%al         byte form
        assert_eq!(d(&[0x8a, 0x03]).size, 1);

        // 89 03        mov %eax,(%rbx)        store
        let m = d(&[0x89, 0x03]);
        assert!(m.write);
        assert_eq!((m.size, m.reg), (4, 0));

        // 44 89 0b     mov %r9d,(%rbx)        REX.R extends the register number
        assert_eq!(d(&[0x44, 0x89, 0x0b]).reg, 9);
    }

    #[test]
    fn displacement_and_sib_are_counted_in_the_length() {
        // 8b 43 10           mov 0x10(%rbx),%eax
        assert_eq!(d(&[0x8b, 0x43, 0x10]).len, 3);
        // 8b 83 00 01 00 00  mov 0x100(%rbx),%eax
        assert_eq!(d(&[0x8b, 0x83, 0x00, 0x01, 0x00, 0x00]).len, 6);
        // 8b 04 8b           mov (%rbx,%rcx,4),%eax   (SIB)
        assert_eq!(d(&[0x8b, 0x04, 0x8b]).len, 3);
        // 8b 05 xx xx xx xx  mov d(%rip),%eax
        assert_eq!(d(&[0x8b, 0x05, 0x11, 0x22, 0x33, 0x44]).len, 6);
    }

    #[test]
    fn immediate_stores_carry_the_value() {
        // c7 03 78 56 34 12  movl $0x12345678,(%rbx)
        let m = d(&[0xc7, 0x03, 0x78, 0x56, 0x34, 0x12]);
        assert!(m.write);
        assert_eq!((m.size, m.imm, m.len), (4, Some(0x1234_5678), 6));

        // c6 03 ff           movb $0xff,(%rbx)
        let m = d(&[0xc6, 0x03, 0xff]);
        assert_eq!((m.size, m.imm, m.len), (1, Some(0xff), 3));

        // 48 c7 03 ff ff ff ff  movq $-1,(%rbx)  -- imm32 sign-extended to 64
        let m = d(&[0x48, 0xc7, 0x03, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!((m.size, m.imm), (8, Some(u64::MAX)));
    }

    #[test]
    fn movzx_and_movsx_report_their_extension() {
        // 0f b6 03     movzbl (%rbx),%eax
        let m = d(&[0x0f, 0xb6, 0x03]);
        assert_eq!((m.size, m.dst_size, m.sign_extend), (1, 4, false));
        // 0f bf 03     movswl (%rbx),%eax
        let m = d(&[0x0f, 0xbf, 0x03]);
        assert_eq!((m.size, m.dst_size, m.sign_extend), (2, 4, true));
        // 48 63 03     movslq (%rbx),%rax
        let m = d(&[0x48, 0x63, 0x03]);
        assert_eq!((m.size, m.dst_size, m.sign_extend), (4, 8, true));
    }

    #[test]
    fn refuses_what_it_cannot_faithfully_emulate() {
        // Register-direct: no memory operand, so it cannot be the MMIO fault.
        assert!(decode_mem_access(&[0x8b, 0xc3]).is_none());
        // AH/CH/DH/BH without REX are not the low byte of RSP/RBP/RSI/RDI.
        assert!(decode_mem_access(&[0x88, 0x23]).is_none()); // mov %ah,(%rbx)
        // ...but with REX the same encoding means SPL and is fine.
        assert_eq!(d(&[0x40, 0x88, 0x23]).reg, 4);
        // Arithmetic on memory would need flag emulation; refuse, don't guess.
        assert!(decode_mem_access(&[0x01, 0x03]).is_none()); // add %eax,(%rbx)
        assert!(decode_mem_access(&[0x87, 0x03]).is_none()); // xchg %eax,(%rbx)
        // c7 /1 is not `mov`.
        assert!(decode_mem_access(&[0xc7, 0x0b, 0, 0, 0, 0]).is_none());
        // Truncated instructions must not be invented.
        assert!(decode_mem_access(&[0x8b]).is_none());
        assert!(decode_mem_access(&[0xc7, 0x03, 0x01]).is_none());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(bytes: &[u8]) -> Decoded {
        decode(bytes).expect("should decode")
    }

    #[test]
    fn single_byte_privileged() {
        assert_eq!(d(&[0xf4]).insn, Insn::Hlt);
        assert_eq!(d(&[0xf4]).len, 1);
        assert_eq!(d(&[0xfa]).insn, Insn::Cli);
        assert_eq!(d(&[0xfb]).insn, Insn::Sti);
    }

    #[test]
    fn port_io_forms_and_sizes() {
        // out %al,%dx  /  in %dx,%eax
        assert_eq!(d(&[0xee]).insn, Insn::Out { port: Port::Dx, size: 1 });
        assert_eq!(d(&[0xed]).insn, Insn::In { port: Port::Dx, size: 4 });
        // 0x66 prefix narrows to 16-bit and counts toward the length
        let x = d(&[0x66, 0xed]);
        assert_eq!(x.insn, Insn::In { port: Port::Dx, size: 2 });
        assert_eq!(x.len, 2);
        // immediate-port forms carry one extra byte
        let y = d(&[0xe6, 0x80]);
        assert_eq!(y.insn, Insn::Out { port: Port::Imm(0x80), size: 1 });
        assert_eq!(y.len, 2);
    }

    #[test]
    fn control_register_moves_decode_regs() {
        // 0f 20 d8 = mov %cr3,%rax
        assert_eq!(d(&[0x0f, 0x20, 0xd8]).insn, Insn::MovFromCr { cr: 3, gpr: 0 });
        // 0f 22 d8 = mov %rax,%cr3
        assert_eq!(d(&[0x0f, 0x22, 0xd8]).insn, Insn::MovToCr { cr: 3, gpr: 0 });
        // REX.R selects CR8; REX.B selects the extended GPR r9.
        let x = d(&[0x44, 0x0f, 0x20, 0xc1]);
        assert_eq!(x.insn, Insn::MovFromCr { cr: 8, gpr: 1 });
        let y = d(&[0x41, 0x0f, 0x22, 0xc1]);
        assert_eq!(y.insn, Insn::MovToCr { cr: 0, gpr: 9 });
        assert_eq!(y.len, 4);
    }

    #[test]
    fn msr_and_cpuid() {
        assert_eq!(d(&[0x0f, 0x32]).insn, Insn::Rdmsr);
        assert_eq!(d(&[0x0f, 0x30]).insn, Insn::Wrmsr);
        assert_eq!(d(&[0x0f, 0x31]).insn, Insn::Rdtsc);
        assert_eq!(d(&[0x0f, 0xa2]).insn, Insn::Cpuid);
    }

    #[test]
    fn group7_register_and_memory_forms() {
        // 0f 01 f8 = swapgs (mod=11, reg=7, rm=0)
        let s = d(&[0x0f, 0x01, 0xf8]);
        assert_eq!(s.insn, Insn::Swapgs);
        assert_eq!(s.len, 3);
        // 0f 01 f9 = rdtscp
        assert_eq!(d(&[0x0f, 0x01, 0xf9]).insn, Insn::Rdtscp);
        // 0f 01 15 <disp32> = lgdt rip-relative, 7 bytes total
        let l = d(&[0x0f, 0x01, 0x15, 0x10, 0, 0, 0]);
        assert_eq!(
            l.insn,
            Insn::Lgdt(MemOperand { rip_relative: true, disp: 0x10, scale: 1, ..Default::default() })
        );
        assert_eq!(l.len, 7);
        // 0f 01 39 = invlpg (rcx), mod=00 rm=001, 3 bytes
        let g = d(&[0x0f, 0x01, 0x39]);
        assert!(matches!(g.insn, Insn::Invlpg(_)));
        assert_eq!(g.len, 3);
    }

    #[test]
    fn modrm_length_covers_sib_and_disp() {
        // mod=01 (disp8) with SIB: 0f 01 54 24 08 = lgdt 0x8(%rsp)
        assert_eq!(d(&[0x0f, 0x01, 0x54, 0x24, 0x08]).len, 5);
        // mod=10 (disp32) with SIB
        assert_eq!(d(&[0x0f, 0x01, 0x94, 0x24, 0, 0, 0, 0]).len, 8);
    }

    #[test]
    fn unknown_bytes_are_rejected_not_guessed() {
        // A plain `mov %rax,%rbx` is not in our map: we must return None so the
        // caller reports a real fault instead of skipping an unknown length.
        assert!(decode(&[0x48, 0x89, 0xc3]).is_none());
        assert!(decode(&[]).is_none());
        // Truncated instruction must not panic.
        assert!(decode(&[0x0f]).is_none());
        assert!(decode(&[0x0f, 0x20]).is_none());
    }
}
