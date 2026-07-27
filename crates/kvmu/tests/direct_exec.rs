//! End-to-end tests for the direct-execution vCPU.
//!
//! These run real guest instructions on the real CPU and assert the resulting
//! exit sequence, so they cover the whole path: guest entry, hardware trap,
//! decode, emulate, and resume.
//!
//! Each test uses a distinct arena base because cargo runs tests concurrently
//! in one process and the arenas are mapped at fixed addresses.

use kvmu::exit::IoDir;
use kvmu::{Arena, Exit, Vcpu};

const SERIAL: u16 = 0x3f8;

fn run_guest(base: u64, code: &[u8], io_in: &[u32]) -> (Vec<Exit>, u64) {
    let mut arena = Arena::new(base, 1 << 16).expect("map arena");
    arena.write(0, code);
    let mut vcpu = Vcpu::new(arena);
    vcpu.regs.rip = base;
    vcpu.regs.rsp = base + (1 << 16) - 0x100;
    vcpu.regs.rflags = 0x2;
    vcpu.sregs.cr3 = 0xdead_0000;

    let mut exits = Vec::new();
    let mut next_in = io_in.iter().copied();
    for _ in 0..64 {
        let e = vcpu.run();
        exits.push(e);
        match e {
            Exit::Io { dir: IoDir::In, .. } => {
                vcpu.complete_io_in(next_in.next().unwrap_or(0));
            }
            Exit::Hlt => break,
            e if e.is_terminal() => break,
            _ => {}
        }
    }
    (exits, vcpu.emulated_insns)
}

#[test]
fn port_io_round_trip_and_halt() {
    // mov $0x3f8,%edx ; mov $0x41,%al ; out ; in ; out ; hlt
    let code = [
        0xba, 0xf8, 0x03, 0x00, 0x00, //  mov $0x3f8,%edx
        0xb0, 0x41, //                    mov $0x41,%al
        0xee, //                          out %al,%dx
        0xec, //                          in  %dx,%al
        0xee, //                          out %al,%dx
        0xf4, //                          hlt
    ];
    let (exits, emulated) = run_guest(0x0000_3000_0000_0000, &code, &[0x5a]);

    assert_eq!(
        exits,
        vec![
            Exit::Io { dir: IoDir::Out, port: SERIAL, size: 1, value: 0x41 },
            Exit::Io { dir: IoDir::In, port: SERIAL, size: 1, value: 0 },
            // The value supplied by the VMM must reach AL and come back out.
            Exit::Io { dir: IoDir::Out, port: SERIAL, size: 1, value: 0x5a },
            Exit::Hlt,
        ]
    );
    // Exactly the four privileged instructions, and nothing else.
    assert_eq!(emulated, 4);
}

#[test]
fn arithmetic_runs_natively_without_exiting() {
    // A loop of 1000 iterations plus two `mov`s: none of it may trap.
    // xor %eax,%eax ; xor %ecx,%ecx ; inc %ecx ; add %ecx,%eax ;
    // cmp $1000,%ecx ; jne -12 ; mov $0x3f8,%edx ; out ; hlt
    let code = [
        0x31, 0xc0, //                          xor %eax,%eax
        0x31, 0xc9, //                          xor %ecx,%ecx
        0xff, 0xc1, //                          inc %ecx
        0x01, 0xc8, //                          add %ecx,%eax
        0x81, 0xf9, 0xe8, 0x03, 0x00, 0x00, //  cmp $1000,%ecx
        0x75, 0xf4, //                          jne -12
        0xba, 0xf8, 0x03, 0x00, 0x00, //        mov $0x3f8,%edx
        0xee, //                                out %al,%dx
        0xf4, //                                hlt
    ];
    let (exits, emulated) = run_guest(0x0000_3100_0000_0000, &code, &[]);

    // sum(1..=1000) = 500500 = 0x7a314, so AL holds 0x14.
    assert_eq!(
        exits,
        vec![
            Exit::Io { dir: IoDir::Out, port: SERIAL, size: 1, value: 0x14 },
            Exit::Hlt,
        ]
    );
    // ~6000 guest instructions executed, only the `out` and `hlt` emulated.
    assert_eq!(emulated, 2);
}

#[test]
fn control_register_reads_are_virtualised() {
    // mov %cr3,%rax ; mov $0x3f8,%edx ; out %ax,%dx (16-bit) ; hlt
    let code = [
        0x0f, 0x20, 0xd8, //                mov %cr3,%rax
        0xba, 0xf8, 0x03, 0x00, 0x00, //    mov $0x3f8,%edx
        0x66, 0xef, //                      out %ax,%dx  (0x66 -> 16-bit)
        0xf4, //                            hlt
    ];
    let (exits, _) = run_guest(0x0000_3200_0000_0000, &code, &[]);
    // The guest must observe *our* CR3, never the host's.
    assert_eq!(
        exits[0],
        Exit::Io { dir: IoDir::Out, port: SERIAL, size: 2, value: 0x0000 }
    );
    assert_eq!(exits[1], Exit::Hlt);
}

#[test]
fn cpuid_returns_synthetic_values_not_the_host() {
    // xor %eax,%eax ; cpuid ; hlt   -- EBX must be "Genu", not the host vendor.
    let code = [
        0x31, 0xc0, //        xor %eax,%eax
        0x0f, 0xa2, //        cpuid
        0xf4, //              hlt
    ];
    let mut arena = Arena::new(0x0000_3300_0000_0000, 1 << 16).unwrap();
    arena.write(0, &code);
    let mut vcpu = Vcpu::new(arena);
    let faulting = vcpu.enable_cpuid_faulting();
    if !faulting {
        eprintln!("skipping: CPUID faulting unavailable on this CPU");
        return;
    }
    vcpu.regs.rip = 0x0000_3300_0000_0000;
    vcpu.regs.rsp = 0x0000_3300_0000_0000 + (1 << 16) - 0x100;
    vcpu.regs.rflags = 0x2;

    assert_eq!(vcpu.run(), Exit::Hlt);
    assert_eq!(vcpu.regs.rbx, u32::from_le_bytes(*b"Genu") as u64);
    assert_eq!(vcpu.regs.rdx, u32::from_le_bytes(*b"ineI") as u64);
    assert_eq!(vcpu.regs.rcx, u32::from_le_bytes(*b"ntel") as u64);
}

#[test]
fn undecodable_instruction_reports_rather_than_guessing() {
    // `ud2` (0f 0b) is architecturally guaranteed to raise #UD, which reaches us
    // as SIGILL. We do not decode it, so the vCPU must report it rather than
    // skipping an instruction of unknown length.
    //
    // Note: `sysenter` is *not* a valid probe here. On Intel it remains legal in
    // long mode whenever IA32_SYSENTER_CS is non-zero -- which Linux sets for the
    // 32-bit compat path -- so it transfers into the kernel instead of faulting.
    let code = [0x0f, 0x0b, 0xf4];
    let (exits, _) = run_guest(0x0000_3400_0000_0000, &code, &[]);
    match exits[0] {
        Exit::UnknownInstruction { rip, bytes } => {
            assert_eq!(rip, 0x0000_3400_0000_0000);
            assert_eq!(&bytes[..2], &[0x0f, 0x0b]);
        }
        other => panic!("expected UnknownInstruction, got {other:?}"),
    }
}
