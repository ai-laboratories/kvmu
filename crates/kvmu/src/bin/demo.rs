//! Runs a guest program on the direct-execution vCPU.
//!
//! The point of the demo is the *ratio*: a long arithmetic loop executes as real
//! instructions on the real CPU at native speed, while only the handful of
//! privileged instructions surrounding it are emulated. Compare that with a
//! software interpreter, where every one of those iterations costs a dispatch.

use kvmu::exit::IoDir;
use kvmu::{Arena, Exit, Vcpu};

const ARENA_BASE: u64 = 0x0000_2000_0000_0000;
const ARENA_SIZE: usize = 1 << 20;
const SERIAL_PORT: u16 = 0x3f8;

/// Iterations of the native loop. Chosen large enough that the wall-clock time
/// is dominated by guest execution rather than setup.
const LOOP_N: u32 = 200_000_000;

/// Hand-assembled 64-bit guest. Long mode only: Firecracker enters the kernel
/// already in 64-bit mode with paging on, so there is no real mode to support.
fn guest_code() -> Vec<u8> {
    let mut c: Vec<u8> = Vec::new();
    // --- executes natively, never trapping -------------------------------
    c.extend_from_slice(&[0x31, 0xc0]); //  0: xor  %eax,%eax
    c.extend_from_slice(&[0x31, 0xc9]); //  2: xor  %ecx,%ecx
    c.extend_from_slice(&[0xff, 0xc1]); //  4: inc  %ecx        <- loop top
    c.extend_from_slice(&[0x01, 0xc8]); //  6: add  %ecx,%eax
    c.push(0x81); //  8: cmp  $LOOP_N,%ecx
    c.push(0xf9);
    c.extend_from_slice(&LOOP_N.to_le_bytes());
    c.extend_from_slice(&[0x75, 0xf4]); // 14: jne  loop top (-12)

    // --- from here on, every instruction traps to the VMM ----------------
    c.extend_from_slice(&[0xba, 0xf8, 0x03, 0x00, 0x00]); // 16: mov $0x3f8,%edx
    c.push(0xee); // 21: out %al,%dx     -> Io(Out): low byte of the sum
    c.extend_from_slice(&[0x0f, 0x20, 0xd8]); // 22: mov %cr3,%rax  -> emulated
    c.push(0xee); // 25: out %al,%dx     -> Io(Out): low byte of CR3
    c.extend_from_slice(&[0x31, 0xc0]); // 26: xor %eax,%eax
    c.extend_from_slice(&[0x0f, 0xa2]); // 28: cpuid           -> emulated
    // cpuid writes all four of EAX/EBX/ECX/EDX, so the port register is now
    // clobbered and has to be reloaded before the next `out`.
    c.extend_from_slice(&[0xba, 0xf8, 0x03, 0x00, 0x00]); // 30: mov $0x3f8,%edx
    c.extend_from_slice(&[0x89, 0xd8]); // 35: mov %ebx,%eax
    c.push(0xee); // 37: out %al,%dx     -> Io(Out): 'G' of "Genu"
    c.push(0xec); // 38: in  %dx,%al     -> Io(In): VMM supplies a byte
    c.push(0xee); // 39: out %al,%dx     -> Io(Out): echo it back
    c.push(0xf4); // 40: hlt             -> Exit::Hlt
    c
}

fn show(v: u32) -> String {
    let b = (v & 0xff) as u8;
    if b.is_ascii_graphic() {
        format!("{v:#04x} '{}'", b as char)
    } else {
        format!("{v:#04x}")
    }
}

fn main() {
    let mut arena = match Arena::new(ARENA_BASE, ARENA_SIZE) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("could not map guest arena at {ARENA_BASE:#x}: {e}");
            std::process::exit(1);
        }
    };

    let code = guest_code();
    arena.write(0, &code);
    println!("guest image: {} bytes at {:#x}", code.len(), ARENA_BASE);

    let mut vcpu = Vcpu::new(arena);
    let faulting = vcpu.enable_cpuid_faulting();
    println!(
        "cpuid faulting: {}",
        if faulting {
            "enabled (guest sees our synthetic CPUID)"
        } else {
            "UNAVAILABLE - guest would see the host CPU"
        }
    );

    vcpu.regs.rip = ARENA_BASE;
    vcpu.regs.rsp = ARENA_BASE + ARENA_SIZE as u64 - 0x100;
    vcpu.regs.rflags = 0x2;
    vcpu.sregs.cr3 = 0x9000; // where Firecracker puts the guest PML4

    println!("\nrunning {LOOP_N} native loop iterations, then trapping...\n");
    let t0 = std::time::Instant::now();
    let mut exits = 0u64;

    loop {
        let exit = vcpu.run();
        exits += 1;
        match exit {
            Exit::Io { dir: IoDir::Out, port, value, .. } => {
                let tag = if port == SERIAL_PORT { "" } else { "  (unexpected port)" };
                println!("  exit {exits}: IO_OUT  port {port:#x} <- {}{tag}", show(value));
            }
            Exit::Io { dir: IoDir::In, port, .. } => {
                // The VMM answers the read, exactly as it would through kvm_run.
                let answer = b'K' as u32;
                println!("  exit {exits}: IO_IN   port {port:#x} -> {}", show(answer));
                vcpu.complete_io_in(answer);
            }
            Exit::Hlt => {
                println!("  exit {exits}: HLT");
                break;
            }
            other => {
                println!("  exit {exits}: {other:?}");
                if other.is_terminal() {
                    eprintln!("\nguest stopped on a terminal exit");
                    std::process::exit(1);
                }
                break;
            }
        }
    }

    let dt = t0.elapsed();
    let native = LOOP_N as u64 * 4; // 4 instructions per loop iteration
    println!("\n--- results ---");
    println!("wall clock              : {dt:?}");
    println!("guest instructions run  : ~{native} (natively, on the real CPU)");
    println!("instructions emulated   : {}", vcpu.emulated_insns);
    println!("VMM exits               : {exits}");
    println!(
        "emulated fraction       : {:.9}%",
        vcpu.emulated_insns as f64 * 100.0 / native as f64
    );
    println!(
        "effective rate          : {:.2} G guest-insn/s",
        native as f64 / dt.as_secs_f64() / 1e9
    );
    println!("final guest RAX         : {:#x}", vcpu.regs.rax);
}
