//! Direct-execution vCPU.
//!
//! # How this differs from an emulator
//!
//! Guest instructions are not interpreted. They are executed by the real CPU, in
//! ring 3, at full speed. Only instructions the hardware *refuses* to run in
//! ring 3 ever reach us, and it delivers those as signals:
//!
//! | guest action                     | host mechanism            | signal   |
//! |----------------------------------|---------------------------|----------|
//! | `hlt`, `in`/`out`, `mov %cr*`, `wrmsr`, `cli`, `swapgs`, ... | #GP at CPL 3 | `SIGSEGV` |
//! | `cpuid`                          | Intel CPUID faulting      | `SIGSEGV` |
//! | guest-userspace `syscall`        | Syscall User Dispatch     | `SIGSYS`  |
//! | access to an unmapped guest page | host page fault           | `SIGSEGV` |
//!
//! All four were measured working on stock Linux from unprivileged userspace --
//! no kernel module, no `/dev/kvm`, no nested-virt flag. That is what makes this
//! runnable inside an ordinary cloud VM.
//!
//! # Entering and leaving the guest
//!
//! `run()` saves the host register state with `getcontext`, then `setcontext`s
//! into the guest. A trap lands in [`on_signal`] with the guest's full register
//! file in the `ucontext`. From there we either
//!
//!  * emulate the instruction, patch the `ucontext`, and return -- `sigreturn`
//!    resumes the guest, having never left the kernel's signal path; or
//!  * copy the saved host context over the `ucontext` and return, so `sigreturn`
//!    lands back in `run()` just after `getcontext`, producing a VMM exit.
//!
//! The second path is the software equivalent of a VM exit.

use std::cell::Cell;
use std::os::raw::{c_int, c_void};

use crate::decode::{decode, Insn, Port};
use crate::exit::{Exit, IoDir};

extern "C" {
    fn getcontext(ucp: *mut libc::ucontext_t) -> c_int;
    fn setcontext(ucp: *const libc::ucontext_t) -> c_int;
}

/// Signal used to pull a vCPU out of guest execution so a pending interrupt can
/// be delivered. This is the same trick real VMMs use to force a VM exit: raise
/// the interrupt, then kick the thread. If it lands while the vCPU is in host
/// code it is harmless -- the interrupt is delivered at the next guest entry.
pub const KICK_SIGNAL: c_int = libc::SIGUSR1;

/// The host's TSC frequency in Hz, measured once and cached.
///
/// The guest's `rdtsc` executes natively on the host TSC, so the guest's TSC
/// frequency *is* the host's -- it cannot be chosen, only reported. It has to be
/// reported, though: a Firecracker guest has no legacy PIC in its MADT, so
/// `pit_calibrate_tsc()` refuses to run and CPUID leaf 0x15 is the only channel
/// left for telling the guest how fast its clock ticks.
pub fn host_tsc_hz() -> u64 {
    static TSC_HZ: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *TSC_HZ.get_or_init(|| {
        // SAFETY: rdtsc is unprivileged and has no side effects.
        let rdtsc = || unsafe { core::arch::x86_64::_rdtsc() };
        let (t0, c0) = (now_ns(), rdtsc());
        std::thread::sleep(std::time::Duration::from_millis(20));
        let (t1, c1) = (now_ns(), rdtsc());
        let (dt, dc) = (t1.saturating_sub(t0), c1.saturating_sub(c0));
        if dt == 0 {
            return 0;
        }
        // Round to the nearest 1kHz; the guest divides by this and a jittery
        // last digit only adds noise to its timebase.
        let hz = (dc as u128 * 1_000_000_000u128 / dt as u128) as u64;
        (hz + 500) / 1000 * 1000
    })
}

/// Host monotonic time in nanoseconds, the timebase every in-kernel device
/// derives from. `clock_gettime` is async-signal-safe and resolves through the
/// vDSO, so this is callable from the trap handler without a syscall.
pub fn now_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: writing a well-formed timespec we own.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

const ARCH_SET_GS: c_int = 0x1001;
const ARCH_SET_CPUID: c_int = 0x1012;

/// Segment-base MSRs. x86-64 Linux reaches every per-CPU variable through
/// `%gs`, so these are not optional for a real guest kernel.
const MSR_FS_BASE: u32 = 0xc000_0100;
const MSR_GS_BASE: u32 = 0xc000_0101;
const MSR_KERNEL_GS_BASE: u32 = 0xc000_0102;
const MSR_EFER: u32 = 0xc000_0080;
const MSR_STAR: u32 = 0xc000_0081;
const MSR_LSTAR: u32 = 0xc000_0082;
const MSR_SFMASK: u32 = 0xc000_0084;

/// Syscall User Dispatch. This is what stops a guest-userspace `syscall` from
/// executing against the **host** kernel.
///
/// The selector is a single byte the kernel reads at every syscall entry: BLOCK
/// makes the syscall raise `SIGSYS` instead of running. We hold it at BLOCK only
/// while guest ring-3 code is executing, and the trap handler drops it back to
/// ALLOW as its very first action so that our own libc calls work.
const PR_SET_SYSCALL_USER_DISPATCH: i32 = 59;
const PR_SYS_DISPATCH_ON: libc::c_ulong = 1;
const SUD_ALLOW: u8 = 0;
const SUD_BLOCK: u8 = 1;

static SUD_SELECTOR: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(SUD_ALLOW);

/// The kernel's `struct sigaction`, which -- unlike glibc's -- carries the
/// restorer. We read it back rather than installing our own so that the SUD
/// exempt range can cover the trampoline libc actually uses.
#[repr(C)]
#[derive(Default)]
struct KernelSigaction {
    handler: usize,
    flags: u64,
    restorer: usize,
    mask: u64,
}

/// Turn on Syscall User Dispatch for this thread.
///
/// The exempt range is the page holding the signal restorer. Returning from the
/// trap handler runs `rt_sigreturn`, which is itself a syscall -- and we resume
/// the guest *through* that return with the selector already set back to BLOCK,
/// so without the exemption every resume would recurse straight into `SIGSYS`.
fn enable_sud() -> bool {
    let mut old = KernelSigaction::default();
    // SAFETY: rt_sigaction with a null `new` only reads the current disposition.
    let r = unsafe {
        libc::syscall(
            libc::SYS_rt_sigaction,
            libc::SIGSEGV,
            std::ptr::null::<KernelSigaction>(),
            &mut old as *mut KernelSigaction,
            8usize,
        )
    };
    let (offset, len) = if r == 0 && old.restorer != 0 {
        (old.restorer & !0xfff, 0x1000usize)
    } else {
        (0, 0)
    };
    SUD_SELECTOR.store(SUD_ALLOW, std::sync::atomic::Ordering::SeqCst);
    // SAFETY: prctl with a selector that outlives the thread (it is a static).
    let ok = unsafe {
        libc::prctl(
            PR_SET_SYSCALL_USER_DISPATCH,
            PR_SYS_DISPATCH_ON,
            offset,
            len,
            &SUD_SELECTOR as *const _ as usize,
        )
    } == 0;
    if debug_enabled() {
        eprintln!(
            "kvmu: SUD enable={ok} restorer={:#x} exempt=[{offset:#x},+{len:#x})",
            old.restorer
        );
    }
    ok
}

/// Write a diagnostic straight to fd 2 with no allocation and no locks.
///
/// `eprintln!` formats through the Rust heap and takes a lock, which already
/// killed this process once from inside a signal handler (§9). A *nested* trap
/// is exactly the case where that matters, so this path may not use it.
fn raw_trace(tag: &[u8], vals: &[(&[u8], u64)]) {
    fn push(buf: &mut [u8; 256], n: &mut usize, s: &[u8]) {
        for &b in s {
            if *n < buf.len() {
                buf[*n] = b;
                *n += 1;
            }
        }
    }
    let mut buf = [0u8; 256];
    let mut n = 0usize;
    push(&mut buf, &mut n, b"kvmu: ");
    push(&mut buf, &mut n, tag);
    for (k, v) in vals {
        push(&mut buf, &mut n, b" ");
        push(&mut buf, &mut n, k);
        push(&mut buf, &mut n, b"=0x");
        let mut hex = [0u8; 16];
        let mut i = 16usize;
        let mut x = *v;
        loop {
            i -= 1;
            hex[i] = b"0123456789abcdef"[(x & 0xf) as usize];
            x >>= 4;
            if x == 0 {
                break;
            }
        }
        push(&mut buf, &mut n, &hex[i..]);
    }
    push(&mut buf, &mut n, b"\n");
    // SAFETY: write(2) on fd 2 from a buffer we own. Async-signal-safe.
    unsafe { libc::write(2, buf.as_ptr() as *const libc::c_void, n) };
}

/// True while a trap handler is on this thread's stack, so a *second* trap
/// taken while servicing the first can be recognised and reported.
/// FS base to install *after* `on_signal` returns, or `u64::MAX` for "leave the
/// host's alone".
///
/// The switch cannot be done from Rust: anything that runs after it -- the
/// function epilogue, the signal restorer -- would be host code executing with
/// the guest's FS base, and its first TLS access faults. That re-enters the
/// handler, which does the same thing again, and the recursion exhausts the
/// alternate stack. So the trampoline performs it as its literally last act.
static PENDING_GUEST_FS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(u64::MAX);

static IN_HANDLER: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Is `KVMU_DEBUG` set?
///
/// A plain atomic read with **no lazy initialisation**, because every caller is
/// on the fault path and therefore inside the signal handler. `std::env::var_os`
/// takes a lock and allocates, and the Rust heap is not signal-handler safe
/// (§9) -- doing it lazily here crashed the process inside `memmove`. The flag
/// is published once from `Vcpu::run()`, in host context; until then it reads
/// false, which only costs diagnostics.
static DEBUG_ON: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[inline]
fn debug_enabled() -> bool {
    DEBUG_ON.load(std::sync::atomic::Ordering::Relaxed)
}

/// Publish the debug flag. Host context only.
fn init_debug_flag() {
    DEBUG_ON.store(
        debug_enabled(),
        std::sync::atomic::Ordering::Relaxed,
    );
}

#[inline]
fn sud_set(v: u8) {
    SUD_SELECTOR.store(v, std::sync::atomic::Ordering::SeqCst);
}


/// CPUID leaf a guest probes to discover it is running on kvmu. Chosen well
/// clear of the leaves Firecracker synthesises (0x40000000-0x40000001) so this
/// is purely additive; on real KVM an unclaimed hypervisor leaf reads back as
/// zero, which cannot be mistaken for the signature.
const KVMU_CPUID_LEAF: u32 = 0x4000_0010;
/// `KVMU` in each of EBX/ECX/EDX of [`KVMU_CPUID_LEAF`].
const KVMU_SIGNATURE: u32 = u32::from_le_bytes(*b"KVMU");
/// CPUID leaves whose result depends on the subleaf in ECX. For these, an
/// undescribed subleaf must read back as zero rather than falling back to the
/// leaf's first entry -- guests use an all-zero subleaf as the terminator when
/// enumerating, so the fallback turns enumeration into an infinite loop.
const SUBLEAF_INDEXED_CPUID: [u32; 9] =
    [0x4, 0x7, 0xb, 0xd, 0xf, 0x10, 0x12, 0x14, 0x1f];

/// Where the guest publishes the guest-physical address of its paravirt IF
/// word. Writing 0 disables the mechanism again.
const MSR_KVMU_PV_IRQ: u32 = 0x4b56_4d20;
extern "C" {
    fn arch_prctl(code: c_int, addr: libc::c_ulong) -> c_int;
}

// Guest entry.
//
// glibc's `setcontext` cannot be used to enter the guest: it restores only the
// subset of registers the C ABI cares about, and deliberately zeroes RAX to
// return 0 (it also skips RFLAGS, R10 and R11). Entering a guest that way
// silently corrupts its register file -- in particular it discards the value the
// VMM just supplied to complete an `in`. Guest entry must restore *everything*,
// so we do it by hand.
//
// The final `pushq`/`ret` places the guest RIP on the guest stack, which writes
// 8 bytes below the guest's RSP. That is safe for a guest kernel, which x86-64
// Linux builds with `-mno-red-zone` precisely because interrupt delivery
// clobbers that region. Guest userspace, which may use the red zone, runs in a
// separate address space and is entered by `sigreturn` instead.
core::arch::global_asm!(
    ".globl kvmu_guest_enter",
    ".hidden kvmu_guest_enter",
    "kvmu_guest_enter:",
    // rdi = &Regs, esi = the PKRU value to install before entering the guest.
    "pushq 136(%rdi)", // guest RFLAGS via the host stack...
    "popfq",           // ...loaded before any flag-setting work
    "movq 8(%rdi), %rbx",
    "movq 48(%rdi), %rbp",
    "movq 64(%rdi), %r8",
    "movq 72(%rdi), %r9",
    "movq 80(%rdi), %r10",
    "movq 88(%rdi), %r11",
    "movq 96(%rdi), %r12",
    "movq 104(%rdi), %r13",
    "movq 112(%rdi), %r14",
    "movq 120(%rdi), %r15",
    "movq 56(%rdi), %rsp",  // switch to the guest stack
    // Everything still needed from the register file goes onto the *guest*
    // stack now, while the VMM's memory is still readable. Under PKU isolation
    // `Regs` lives behind the protection key, so nothing may be read from it
    // after `wrpkru` below -- which is exactly the bug that closing the key in
    // Rust, before this function, produced.
    "pushq 128(%rdi)",      // guest RIP becomes the return address
    "pushq 40(%rdi)",       // guest RDI
    "pushq 0(%rdi)",        // guest RAX
    "pushq 16(%rdi)",       // guest RCX
    "pushq 24(%rdi)",       // guest RDX
    "pushq 32(%rdi)",       // guest RSI (esi still holds the PKRU value)
    // Close the VMM away. Read of the armed flag is safe: the key is still open.
    "cmpb $0, kvmu_pkru_armed(%rip)",
    "je 4f",
    "movl %esi, %eax",
    "xorl %ecx, %ecx",
    "xorl %edx, %edx",
    "wrpkru",
    "4:",
    // From here on only the guest stack is touched, which is guest memory.
    "popq %rsi",
    "popq %rdx",
    "popq %rcx",
    "popq %rax",
    "popq %rdi",
    "ret",                  // "vmenter"
    ".globl kvmu_guest_enter_end",
    ".hidden kvmu_guest_enter_end",
    "kvmu_guest_enter_end:",
    options(att_syntax)
);

// Signal entry.
//
// The guest can zero the host's FS base without ever trapping: `mov %eax,%fs`
// with a **null selector** is legal at CPL 3, so it executes natively and clears
// FS_BASE. Linux's `secondary_startup_64` does exactly that. Rust's
// `thread_local!` is FS-relative, so the first line of a Rust handler would then
// dereference `%fs:-0xa8` against a zero base and die -- taking the process with
// it, because a fault inside a signal handler is fatal.
//
// The real handler is therefore entered through this trampoline, which restores
// the host FS base before any Rust code runs. `arch_prctl` is used rather than
// `wrfsbase` because the latter needs CR4.FSGSBASE, which is not guaranteed on
// every target host.
//
// The value it restores lives at the base of **this thread's alternate signal
// stack**, found by masking RSP. That is deliberate: the FS base is per-thread,
// and a global would have one thread restoring another's (cargo's concurrent
// tests catch this immediately). A magic word guards against the case where a
// signal somehow arrives on a thread with no alternate stack, so a wrong value
// is never installed.
core::arch::global_asm!(
    ".globl kvmu_signal_trampoline",
    ".hidden kvmu_signal_trampoline",
    "kvmu_signal_trampoline:",
    // The C arguments must be saved before anything below clobbers them:
    // `wrpkru` takes eax/ecx/edx, and rdx is the ucontext.
    "pushq %rdi",                          // sig
    "pushq %rsi",                          // siginfo
    "pushq %rdx",                          // ucontext
    // Locate this thread's alternate signal stack by masking RSP. r11 rather
    // than rax because rax is needed for `wrpkru`, and the guest's r11 is
    // already saved in the ucontext.
    "movq %rsp, %r11",
    "andq $-0x100000, %r11",
    "cmpl $0x6b766d75, (%r11)",            // "kvmu"
    "jne 7f",
    // Re-open the VMM's protection key. This must precede *every* access to VMM
    // memory below -- including the SUD selector, which is an ordinary global
    // and therefore behind the key. The flag lives in the alt stack because a
    // global could not be read here at all.
    "cmpl $0, 16(%r11)",
    "je 7f",
    "xorl %eax, %eax",
    "xorl %ecx, %ecx",
    "xorl %edx, %edx",
    "wrpkru",
    "7:",
    // Re-allow syscalls before the handler runs. Under SUD the selector is
    // still BLOCK on entry, so a syscall would trap straight back into this
    // trampoline and recurse until the process dies. A plain byte store, so it
    // needs no syscall of its own.
    "movb $0, {sud}(%rip)",
    // Restore the host FS base, without which the handler's first TLS access
    // faults: the guest can clear FS_BASE with a null selector load, which is
    // legal at CPL 3 and never traps.
    "cmpl $0x6b766d75, (%r11)",
    "jne 2f",
    "movq 8(%r11), %rax",
    "wrfsbase %rax",                       // one instruction, no syscall
    "2:",
    "popq %rdx",
    "popq %rsi",
    "popq %rdi",
    // `call`, not `jmp`: we need to run after the handler. The extra push it
    // makes would misalign the ABI's 16-byte stack, so compensate first.
    "subq $8, %rsp",
    "call {handler}",
    "addq $8, %rsp",
    // Hand the guest its FS base back as the very last thing before returning
    // to the restorer, so no host instruction ever executes with it loaded.
    //
    // `wrfsbase`, not `arch_prctl`: a single unprivileged instruction, with no
    // syscall for a signal to be delivered on. The syscall version left a window
    // the tick reliably landed in, and the handler it re-entered then ran host
    // code with the guest's FS -- faulting on its first TLS access, and doing it
    // again on the way out, until the alternate stack was exhausted.
    "movq {pending_fs}(%rip), %rax",
    "cmpq $-1, %rax",
    "je 3f",
    "movq $-1, {pending_fs}(%rip)",
    "wrfsbase %rax",
    "3:",
    "ret",
    handler = sym on_signal,
    sud = sym SUD_SELECTOR,
    pending_fs = sym PENDING_GUEST_FS,
    options(att_syntax)
);

/// Every alternate signal stack installed in this process.
///
/// Needed because `sigaltstack` is per-thread while `pkey_mprotect` is
/// process-wide: PKU isolation is armed on one thread but must leave *all* of
/// them reachable, and a thread-local cannot see the others.
static ALL_ALT_STACKS: std::sync::Mutex<Vec<(u64, u64)>> = std::sync::Mutex::new(Vec::new());

/// Set once PKU isolation is armed, so the signal trampoline knows whether it
/// may execute `wrpkru` at all, on the **entry** path.
///
/// A plain global is fine here because guest entry still has the key open when
/// it reads this. The *trap* path cannot use it -- a global is itself behind the
/// key -- so the trampoline reads an equivalent flag from the untagged
/// alternate stack instead.
#[no_mangle]
static mut kvmu_pkru_armed: u8 = 0;

/// Offset in the alt-stack header of the trap path's copy of the armed flag.
const ALT_STACK_PKRU_ARMED: usize = 16;

/// Size and alignment of the alternate signal stack. The alignment is what lets
/// the trampoline find the stack's base from RSP alone.
const ALT_STACK_SIZE: usize = 1 << 20;
/// Marks a genuine kvmu alternate stack.
const ALT_STACK_MAGIC: u32 = 0x6b76_6d75; // "kvmu"

const ARCH_GET_FS: c_int = 0x1003;

extern "C" {
    fn kvmu_signal_trampoline();
    /// Load a full guest register file and begin executing guest code.
    /// Never returns: control comes back only through a trap.
    fn kvmu_guest_enter(regs: *const Regs, pkru: u32) -> !;
    /// One past the last byte of [`kvmu_guest_enter`], so the signal handler can
    /// recognise a fault taken inside the entry sequence itself.
    fn kvmu_guest_enter_end();
}

/// Whether the statistics histograms are being collected. Off by default: the
/// hash-map update is small but it sits on the trap path, which is the very
/// thing being measured.
fn stats_enabled() -> bool {
    std::env::var_os("KVMU_STATS").is_some_and(|v| !v.is_empty())
}

/// A stable name per instruction kind, for the histogram.
fn insn_name(i: &Insn) -> &'static str {
    match i {
        Insn::Hlt => "hlt",
        Insn::In { .. } => "in",
        Insn::Out { .. } => "out",
        // Split by register: these are the largest non-exit trap source in a
        // boot, and which control register it is decides what to do about it.
        Insn::MovFromCr { cr, .. } => match cr {
            0 => "mov_from_cr0",
            3 => "mov_from_cr3",
            4 => "mov_from_cr4",
            _ => "mov_from_crN",
        },
        Insn::MovToCr { cr, .. } => match cr {
            0 => "mov_to_cr0",
            3 => "mov_to_cr3",
            4 => "mov_to_cr4",
            _ => "mov_to_crN",
        },
        Insn::MovFromDr { .. } | Insn::MovToDr { .. } => "mov_dr",
        Insn::MovToSeg { .. } => "mov_to_seg",
        Insn::MovFromSeg { .. } => "mov_from_seg",
        Insn::Rdmsr => "rdmsr",
        Insn::Wrmsr => "wrmsr",
        Insn::Rdtsc | Insn::Rdtscp => "rdtsc",
        Insn::Cpuid => "cpuid",
        Insn::Cli => "cli",
        Insn::Sti => "sti",
        Insn::Swapgs => "swapgs",
        Insn::Wbinvd | Insn::Invd => "wbinvd",
        Insn::Lgdt(_) => "lgdt",
        Insn::Lidt(_) => "lidt",
        Insn::Sgdt | Insn::Sidt => "sgdt",
        Insn::Lmsw | Insn::Smsw => "msw",
        Insn::Invlpg(_) => "invlpg",
        Insn::Ltr | Insn::Lldt | Insn::Str | Insn::Sldt | Insn::LtrReg(_) => "tr_ldt",
        Insn::Clac | Insn::Stac => "ac_flag",
        Insn::Iret => "iret",
        Insn::Lret { .. } => "lret",
        Insn::Sysret => "sysret",
        Insn::Xgetbv | Insn::Xsetbv => "xcr",
        Insn::Ud2 => "ud2",
        Insn::NotPrivileged => "not_privileged",
    }
}

/// Read the timestamp counter. Used only for accounting, so the lack of a
/// serialising instruction around it does not matter.
#[inline]
fn rdtsc() -> u64 {
    // SAFETY: rdtsc is unprivileged and has no side effects.
    unsafe { std::arch::x86_64::_rdtsc() }
}

/// Coarse classification of a VM exit, for accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitKind {
    Io = 0,
    Mmio = 1,
    Hlt = 2,
    Syscall = 3,
    PageFault = 4,
    Other = 5,
}

impl ExitKind {
    pub const COUNT: usize = 6;
    pub const NAMES: [&'static str; Self::COUNT] =
        ["io", "mmio", "hlt", "syscall", "pagefault", "other"];

    fn of(e: &Exit) -> ExitKind {
        match e {
            Exit::Io { .. } => ExitKind::Io,
            Exit::Mmio { .. } => ExitKind::Mmio,
            Exit::Hlt => ExitKind::Hlt,
            Exit::Syscall { .. } => ExitKind::Syscall,
            Exit::PageFault { .. } => ExitKind::PageFault,
            _ => ExitKind::Other,
        }
    }
}

/// What a host page fault turned out to be.
enum FaultOutcome {
    /// Not an access to the shadow window; the caller should keep looking.
    NotOurs,
    /// A shadow mapping was installed; re-run the faulting instruction.
    Filled,
    /// The fault was vectored into the guest's own handler; resume there.
    Injected,
    /// An in-kernel device serviced the access; RIP has advanced, resume.
    Emulated,
    /// The guest cannot continue without the VMM.
    Exit(Exit),
}

const RFLAGS_IF: u64 = 1 << 9;
const RFLAGS_TF: u64 = 1 << 8;
const RFLAGS_NT: u64 = 1 << 14;
const RFLAGS_RF: u64 = 1 << 16;
/// Alignment check, and -- far more importantly here -- the flag that lets a
/// supervisor access reach a user page while CR4.SMAP is on.
const RFLAGS_AC: u64 = 1 << 18;
const CR4_SMAP: u64 = 1 << 21;
/// CF PF AF ZF SF OF DF -- the flags ring 3 can actually set. IF and IOPL are
/// the host's and must not be taken from a guest-supplied RFLAGS image.
const RFLAGS_GUEST_SETTABLE: u64 = 0x8d5;

/// A shareable interrupt line into a vCPU.
///
/// Cloned to whoever raises interrupts -- a timer thread, an irqchip, or the
/// VMM -- so the pending set can be updated from another thread while the vCPU
/// is executing guest code. It is a lock-free bitmap because it is also read
/// from the signal handler, where taking a lock could deadlock.
#[derive(Clone, Default)]
pub struct IrqLine(std::sync::Arc<IrqState>);

#[derive(Default)]
struct IrqState {
    /// One bit per interrupt vector, 256 in total.
    pending: [std::sync::atomic::AtomicU64; 4],
}

/// Device interrupt lines waiting to be routed, one bit per GSI.
///
/// An `irqfd` is written by whichever thread owns the device, but turning a GSI
/// into a vector needs the I/O APIC, which lives in `Vcpu` and belongs to the
/// vCPU thread. So the poller only sets a bit here and kicks; the vCPU drains
/// it at its own delivery points. Same shape as [`IrqLine`], and lock-free for
/// the same reason -- it is read from the signal handler.
#[derive(Clone, Default)]
pub struct GsiLine(std::sync::Arc<std::sync::atomic::AtomicU64>);

impl GsiLine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Assert `gsi`. Safe from any thread.
    pub fn raise(&self, gsi: u32) {
        if gsi < 64 {
            self.0.fetch_or(1u64 << gsi, std::sync::atomic::Ordering::Release);
        }
    }

    /// Take everything pending, leaving the set empty.
    pub fn take(&self) -> u64 {
        self.0.swap(0, std::sync::atomic::Ordering::Acquire)
    }
}

impl IrqLine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mark `vector` as pending. Safe to call from any thread at any time.
    pub fn raise(&self, vector: u8) {
        let (w, b) = (vector as usize / 64, vector as usize % 64);
        self.0.pending[w].fetch_or(1u64 << b, std::sync::atomic::Ordering::Release);
    }

    /// Highest pending vector, which is the one a real LAPIC would deliver
    /// first: on x86 a numerically higher vector has higher priority.
    pub fn highest(&self) -> Option<u8> {
        for w in (0..4).rev() {
            let v = self.0.pending[w].load(std::sync::atomic::Ordering::Acquire);
            if v != 0 {
                return Some((w * 64 + (63 - v.leading_zeros() as usize)) as u8);
            }
        }
        None
    }

    fn clear(&self, vector: u8) {
        let (w, b) = (vector as usize / 64, vector as usize % 64);
        self.0.pending[w].fetch_and(!(1u64 << b), std::sync::atomic::Ordering::Release);
    }
}

impl std::fmt::Debug for IrqLine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "IrqLine(highest={:?})", self.highest())
    }
}

/// Why an exception could not be delivered to the guest. Each of these means the
/// guest is in a state a real CPU would escalate to #DF and then a triple fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InjectError {
    #[error("no IDT gate for vector {0}")]
    NoGate(u8),
    #[error("IDT gate for vector {0} is not present")]
    NotPresent(u8),
    #[error("vector {0} uses an IST stack, which needs the TSS")]
    IstUnsupported(u8),
    #[error("guest linear address {0:#x} is not mapped")]
    Unmapped(u64),
    #[error("an interrupt in guest ring 3 needs RSP0, but no TSS has been loaded")]
    NoTss,
}

/// Which in-kernel device an MMIO access landed on.
#[derive(Debug, Clone, Copy)]
enum Device {
    Lapic,
    IoApic,
}

/// Mask a value to `size` bytes.
fn truncate(v: u64, size: u8) -> u64 {
    match size {
        1 => v & 0xff,
        2 => v & 0xffff,
        4 => v & 0xffff_ffff,
        _ => v,
    }
}

/// Sign-extend the low `size` bytes of `v` to 64 bits.
fn sign_extend(v: u64, size: u8) -> u64 {
    match size {
        1 => v as u8 as i8 as i64 as u64,
        2 => v as u16 as i16 as i64 as u64,
        4 => v as u32 as i32 as i64 as u64,
        _ => v,
    }
}

/// True if `rip` is inside the guest-entry trampoline.
///
/// This matters because `kvmu_guest_enter` pushes the guest RIP onto the
/// **guest** stack, and under demand paging that page may not be shadowed yet.
/// The resulting fault belongs to the guest even though RIP is in our own asm.
fn in_entry_trampoline(rip: u64) -> bool {
    let start = kvmu_guest_enter as *const () as u64;
    let end = kvmu_guest_enter_end as *const () as u64;
    rip >= start && rip < end
}

/// Guest general-purpose register file plus RIP and RFLAGS.
///
/// `repr(C)` with this exact field order is load-bearing: `kvmu_guest_enter`
/// addresses these fields by hard-coded byte offset.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Regs {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub rsp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rflags: u64,
}

macro_rules! greg_map {
    ($($field:ident => $reg:ident),* $(,)?) => {
        impl Regs {
            /// Pull the guest register file out of a signal `ucontext`.
            fn load_from(&mut self, uc: &libc::ucontext_t) {
                $( self.$field = uc.uc_mcontext.gregs[libc::$reg as usize] as u64; )*
            }
            /// Push the register file into a `ucontext` so `sigreturn` applies it.
            fn store_to(&self, uc: &mut libc::ucontext_t) {
                $( uc.uc_mcontext.gregs[libc::$reg as usize] = self.$field as libc::greg_t; )*
                // RFLAGS.AC must never reach the CPU. The host runs with
                // CR0.AM set, so a real AC enables alignment checking for
                // everything that runs next -- guest code *and* this handler on
                // its way out. Guest AC lives in `Sregs::ac` instead.
                uc.uc_mcontext.gregs[libc::REG_EFL as usize] &= !(1 << 18);
            }
        }
    };
}

greg_map! {
    rax => REG_RAX, rbx => REG_RBX, rcx => REG_RCX, rdx => REG_RDX,
    rsi => REG_RSI, rdi => REG_RDI, rbp => REG_RBP, rsp => REG_RSP,
    r8  => REG_R8,  r9  => REG_R9,  r10 => REG_R10, r11 => REG_R11,
    r12 => REG_R12, r13 => REG_R13, r14 => REG_R14, r15 => REG_R15,
    rip => REG_RIP, rflags => REG_EFL,
}

/// The byte offsets baked into `kvmu_guest_enter`. If a field is reordered or
/// the layout changes, this fails to compile rather than corrupting the guest.
const _: () = {
    macro_rules! check {
        ($($field:ident == $off:expr),* $(,)?) => {$(
            assert!(std::mem::offset_of!(Regs, $field) == $off);
        )*};
    }
    check! {
        rax == 0, rbx == 8, rcx == 16, rdx == 24, rsi == 32, rdi == 40,
        rbp == 48, rsp == 56, r8 == 64, r9 == 72, r10 == 80, r11 == 88,
        r12 == 96, r13 == 104, r14 == 112, r15 == 120, rip == 128, rflags == 136,
    }
};

impl Regs {
    fn get(&self, n: u8) -> u64 {
        match n {
            0 => self.rax, 1 => self.rcx, 2 => self.rdx, 3 => self.rbx,
            4 => self.rsp, 5 => self.rbp, 6 => self.rsi, 7 => self.rdi,
            8 => self.r8, 9 => self.r9, 10 => self.r10, 11 => self.r11,
            12 => self.r12, 13 => self.r13, 14 => self.r14, _ => self.r15,
        }
    }
    fn set(&mut self, n: u8, v: u64) {
        match n {
            0 => self.rax = v, 1 => self.rcx = v, 2 => self.rdx = v, 3 => self.rbx = v,
            4 => self.rsp = v, 5 => self.rbp = v, 6 => self.rsi = v, 7 => self.rdi = v,
            8 => self.r8 = v, 9 => self.r9 = v, 10 => self.r10 = v, 11 => self.r11 = v,
            12 => self.r12 = v, 13 => self.r13 = v, 14 => self.r14 = v, _ => self.r15 = v,
        }
    }
}

/// Guest system state we maintain in software because the hardware copy belongs
/// to the host kernel and is not ours to change.
#[derive(Debug, Default, Clone, Copy)]
pub struct Sregs {
    pub cr0: u64,
    pub cr2: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub cr8: u64,
    pub efer: u64,
    /// XCR0. Only x87 state is claimed, matching a CPUID that does not
    /// advertise XSAVE.
    pub xcr0: u64,
    pub gdt_base: u64,
    pub gdt_limit: u16,
    /// Guest CPL: 0 for the guest kernel, 3 for guest userspace. Both execute in
    /// *host* ring 3, so this is the only record of which one is running -- the
    /// shadow MMU's user/supervisor decision and the interrupt stack switch both
    /// depend on it.
    pub cpl: u8,
    /// Which half of the GS pair is live: false while the guest kernel's own
    /// GS is loaded, true once it has swapped to the user one.
    ///
    /// This is the *instant* of the ring change. The guest publishes its ring
    /// from C (`arch_exit_to_user_mode`), but several instructions of
    /// `entry_64.S` still run afterwards and touch per-CPU data through `%gs` --
    /// so believing the C hook alone makes those kernel accesses look like user
    /// accesses, and the shadow MMU rejects them against a supervisor page.
    /// `swapgs` is the last thing before `iretq`, and it is privileged, so it
    /// traps: combining the two gives both the intent and the exact moment.
    pub user_gs: bool,
    /// Guest `RFLAGS.AC`, kept **virtual**.
    ///
    /// It must never reach the real EFLAGS: the host runs with `CR0.AM` set, so
    /// a real AC turns on x86 alignment checking for everything that executes
    /// afterwards -- including kvmu's own signal handler, whose optimised Rust
    /// does misaligned stack stores. Setting it for real produced
    /// `SIGBUS`/`BUS_ADRALN` the moment the guest ran its first
    /// `stac`-bracketed `clear_user()`, which is `padzero()` zeroing the BSS of
    /// `/init`. Its only real consumer is the SMAP override in the walk.
    pub ac: bool,
    /// Task register and the base of the TSS it selects. `tr_base + 4` is RSP0,
    /// the stack the CPU switches to when an interrupt arrives in ring 3.
    pub tr: u16,
    pub tr_base: u64,
    pub idt_base: u64,
    pub idt_limit: u16,
    /// Guest segment bases.
    ///
    /// `gs_base` is programmed into the **real** GS base while the guest runs:
    /// host userspace does not use GS (measured: host GS base is 0, glibc keeps
    /// its TLS in FS), so the guest can have the register outright and
    /// `%gs:offset` executes natively at full speed.
    ///
    /// `fs_base` is *tracked but not applied*, because FS is where the host's
    /// own TLS lives and the signal handler would fault on its first libc call.
    /// Applying it needs the handler to restore host FS in asm before any Rust
    /// runs; guest userspace is not wired up yet, so it is not needed to boot.
    pub fs_base: u64,
    pub gs_base: u64,
    /// The other half of `swapgs`.
    pub kernel_gs_base: u64,
    /// Guest CS/SS selectors. The guest actually executes with the *host's*
    /// segments, so these are not loaded into the CPU -- they exist because
    /// exception delivery has to push them onto the guest stack, and the guest's
    /// own handlers read `cs & 3` to tell a kernel fault from a user one.
    pub cs: u16,
    pub ss: u16,
    pub ds: u16,
    pub es: u16,
    pub fs: u16,
    pub gs: u16,
    /// Guest view of the interrupt flag. The real RFLAGS.IF belongs to the host,
    /// so `cli`/`sti` are virtualised here.
    pub interrupts_enabled: bool,
}

/// A CPUID leaf result. Supplying these in software is what stops the guest from
/// seeing the host's real CPU model.
#[derive(Debug, Clone, Copy)]
pub struct CpuidEntry {
    pub function: u32,
    pub index: u32,
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
}

/// Pending completion of an `in` instruction, mirroring KVM's protocol where
/// the VMM supplies the value after the exit.
#[derive(Debug, Clone, Copy)]
struct PendingIoIn {
    size: u8,
}

/// The region of host address space in which guest code runs.
///
/// Anything faulting outside this range is a bug in *our* process, not a guest
/// trap, and must not be silently swallowed by the signal handler.
#[derive(Debug)]
pub struct Arena {
    base: u64,
    len: usize,
    ptr: *mut u8,
}

impl Arena {
    /// Map a guest arena at a fixed host address.
    ///
    /// The base is chosen high enough to avoid the host heap and libraries but
    /// below 2^47, since (as measured) ordinary x86-64 Linux userspace cannot
    /// map above that without 5-level paging.
    pub fn new(base: u64, len: usize) -> std::io::Result<Self> {
        // SAFETY: MAP_FIXED_NOREPLACE fails rather than clobbering an existing
        // mapping, so this cannot silently unmap host memory.
        let ptr = unsafe {
            libc::mmap(
                base as *mut c_void,
                len,
                libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error());
        }
        if ptr as u64 != base {
            // SAFETY: the kernel just gave us this mapping.
            unsafe { libc::munmap(ptr, len) };
            return Err(std::io::Error::other("arena moved from requested base"));
        }
        Ok(Self { base, len, ptr: ptr as *mut u8 })
    }

    pub fn base(&self) -> u64 {
        self.base
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    #[inline]
    fn contains(&self, addr: u64) -> bool {
        addr >= self.base && addr - self.base < self.len as u64
    }

    /// Copy bytes into the arena at `offset`.
    pub fn write(&mut self, offset: usize, bytes: &[u8]) {
        assert!(offset + bytes.len() <= self.len, "write past end of arena");
        // SAFETY: bounds asserted; the arena is a live private mapping we own.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), self.ptr.add(offset), bytes.len()) };
    }

    /// Read up to `n` bytes at a host address inside the arena.
    fn peek(&self, addr: u64, out: &mut [u8]) -> usize {
        if !self.contains(addr) {
            return 0;
        }
        let avail = (self.len as u64 - (addr - self.base)) as usize;
        let n = out.len().min(avail);
        // SAFETY: `addr` is inside the arena and `n` is clamped to the remaining
        // length, so the source range lies within our mapping.
        unsafe { std::ptr::copy_nonoverlapping(addr as *const u8, out.as_mut_ptr(), n) };
        n
    }
}

impl Drop for Arena {
    fn drop(&mut self) {
        // SAFETY: we own this mapping and it is still live.
        unsafe { libc::munmap(self.ptr as *mut c_void, self.len) };
    }
}

thread_local! {
    /// This thread's alternate signal stack, as `(base, len)`. Recorded because
    /// PKU isolation must leave it untagged -- the trampoline pushes to it
    /// before it can re-open the key.
    static ALT_STACK_RANGE: Cell<(u64, u64)> = const { Cell::new((0, 0)) };

    /// Whether this thread has the alternate signal stack installed.
    ///
    /// `sigaltstack` is **per-thread**, but `sigaction` is process-wide. A vCPU
    /// created on one thread and run on another therefore has handlers but no
    /// stack to run them on -- and the first guest fault taken on a guest stack
    /// that is not yet shadowed makes the handler fault too, which kills the
    /// process outright without ever entering `on_signal`.
    ///
    /// Firecracker does exactly that: it creates vCPUs on the main thread and
    /// then moves each to its own thread.
    static ALT_STACK: Cell<bool> = const { Cell::new(false) };

    /// Points at the vCPU currently executing guest code on this thread.
    /// Set before entering the guest and cleared on exit, so the signal handler
    /// can find its vCPU. Reading an already-initialised thread-local from a
    /// handler is not formally async-signal-safe, but the slot is written before
    /// any guest instruction can run, so no lazy initialisation happens here.
    static CURRENT: Cell<*mut Vcpu> = const { Cell::new(std::ptr::null_mut()) };
    /// This thread's own FS base, captured before the guest is ever entered.
    static HOST_FS: Cell<u64> = const { Cell::new(0) };
}

pub struct Vcpu {
    pub regs: Regs,
    pub sregs: Sregs,
    pub cpuid: Vec<CpuidEntry>,
    pub msrs: std::collections::HashMap<u32, u64>,
    pub arena: Arena,
    /// Guest physical memory. Only consulted once an MMU is attached; without
    /// one the guest runs flat in the arena.
    pub mem: crate::mem::GuestMemory,
    /// Counts instructions we had to emulate. The ratio of this to wall-clock
    /// work is the headline number for a direct-execution design.
    pub emulated_insns: u64,
    /// Counts shadow page-table fills. Every one is a host `SIGSEGV` plus a
    /// guest page-table walk, so this is the cost of paging under this design.
    pub shadow_fills: u64,
    /// Counts exceptions vectored into the guest's own IDT.
    pub injected_exceptions: u64,
    /// Counts asynchronous interrupts vectored into the guest.
    pub injected_interrupts: u64,
    /// TSC cycles spent inside the trap handler, and how many traps that was.
    ///
    /// This is the number that matters for the wall-clock gap against real KVM:
    /// everything else the guest does runs natively at full speed, so the only
    /// time kvmu can be spending is here.
    pub handler_cycles: u64,
    pub handler_traps: u64,
    /// Exits handed to the VMM, by kind. Indexed by [`ExitKind`].
    ///
    /// Separate from the emulate counters because these are the expensive ones:
    /// an exit unwinds to `run()` and back, where an emulated instruction
    /// returns through `sigreturn` without leaving the kernel's signal path.
    pub exits: [u64; ExitKind::COUNT],
    /// Port-I/O exits by port, for the handful of ports that dominate a boot.
    pub io_exits: std::collections::HashMap<u16, u64>,
    /// Emulated instructions by mnemonic. These are 84% of all traps, so this is
    /// the histogram that says what is worth paravirtualising next.
    pub insn_counts: std::collections::HashMap<&'static str, u64>,
    /// The most recently delivered interrupt vector, so a LAPIC EOI can be
    /// attributed back to the I/O APIC line that raised it.
    last_vector: Option<u8>,
    irq: IrqLine,
    /// Set when isolation should be armed, but the vCPU has not run yet.
    ///
    /// Arming has to happen on the thread that enters the guest, because it
    /// must keep that thread's alternate signal stack untagged -- and a VMM
    /// typically creates its vCPUs on one thread and runs them on another.
    isolation_requested: bool,
    /// PKU isolation, once armed. While the guest runs, the VMM's own pages are
    /// unreachable to it.
    isolation: Option<crate::pkey::GuestIsolation>,
    /// In-kernel local APIC. Firecracker requires an in-kernel irqchip, so when
    /// this is present LAPIC accesses are serviced here and never reach the VMM.
    lapic: Option<crate::lapic::Lapic>,
    /// Legacy timer and interrupt controller. Present together, because the PIT
    /// is only useful once its IRQ0 has somewhere to go.
    pit: Option<crate::pit::Pit>,
    pic: Option<crate::pic::Pic>,
    /// Routes device interrupt lines to vectors.
    ioapic: Option<crate::ioapic::IoApic>,
    /// Monotonic nanosecond clock handed to the LAPIC. Kept as a field so a
    /// test can drive time deterministically.
    pub clock_ns: u64,

    /// Host window in which guest paging is shadowed. `None` means the guest
    /// runs unpaged in the arena, which is what the direct-execution tests do.
    shadow: Option<crate::mmu::Shadow>,

    host_ctx: libc::ucontext_t,
    /// Written by the signal handler, read after `getcontext` returns a second
    /// time. Accessed volatile because the compiler cannot see the control flow
    /// that `setcontext`/`sigreturn` create.
    returning: bool,
    pending_exit: Option<Exit>,
    pending_io_in: Option<PendingIoIn>,
    /// A decoded MMIO load awaiting its value from the VMM.
    pending_mmio_read: Option<crate::decode::MemAccess>,
    cpuid_faulting: bool,
    /// Syscall User Dispatch has been armed on the running thread.
    sud_enabled: bool,
    /// Device interrupt lines raised by an `irqfd` poller on another thread.
    gsi: GsiLine,
    /// Guest-physical address of the paravirt IF word the guest published via
    /// [`MSR_KVMU_PV_IRQ`], if it has. Layout at that address:
    ///
    /// ```text
    ///   +0  u64  flag     1 = the guest is willing to take interrupts
    ///   +8  u64  pending  1 = kvmu is holding one it could not deliver
    /// ```
    ///
    /// Why this exists: `pushfq` is *not* a privileged instruction, so a guest
    /// running in ring 3 reads the host's real EFLAGS -- where IF is always 1 --
    /// and can never observe `sregs.interrupts_enabled`. `popfq` likewise drops
    /// IF silently. Neither faults, so neither can be intercepted. The only way
    /// the guest can both read and write its own IF is through memory that both
    /// sides agree on.
    pv_irq_gpa: Option<u64>,
}

impl Vcpu {
    pub fn new(arena: Arena) -> Box<Self> {
        // SAFETY: ucontext_t is a plain-old-data struct; getcontext will fill it
        // before the zeroed value is ever consumed.
        let host_ctx: libc::ucontext_t = unsafe { std::mem::zeroed() };
        let mut v = Box::new(Vcpu {
            regs: Regs::default(),
            sregs: Sregs { interrupts_enabled: true, ..Default::default() },
            cpuid: default_cpuid(),
            msrs: std::collections::HashMap::new(),
            arena,
            mem: crate::mem::GuestMemory::new(),
            emulated_insns: 0,
            shadow_fills: 0,
            injected_exceptions: 0,
            injected_interrupts: 0,
            handler_cycles: 0,
            handler_traps: 0,
            exits: [0; ExitKind::COUNT],
            io_exits: std::collections::HashMap::new(),
            insn_counts: std::collections::HashMap::new(),
            last_vector: None,
            irq: IrqLine::new(),
            isolation_requested: false,
            isolation: None,
            lapic: None,
            pit: None,
            pic: None,
            ioapic: None,
            clock_ns: 0,
            shadow: None,
            host_ctx,
            returning: false,
            pending_exit: None,
            pending_io_in: None,
            pending_mmio_read: None,
            cpuid_faulting: false,
            sud_enabled: false,
            gsi: GsiLine::new(),
            pv_irq_gpa: None,
        });
        v.install_signal_handlers();
        v
    }

    /// Give this thread an alternate signal stack, if it has not got one.
    ///
    /// Idempotent and cheap, so `run()` can call it every time rather than
    /// requiring the caller to know which thread will execute the guest.
    fn ensure_alt_stack() {
        if ALT_STACK.with(|f| f.get()) {
            return;
        }
        // SAFETY: allocate twice the size so a 1MB-aligned window can be carved
        // out of it, since the trampoline finds the base by masking RSP. The
        // mapping is deliberately leaked: it must outlive any signal that could
        // still be delivered on this thread.
        unsafe {
            let raw = libc::mmap(
                std::ptr::null_mut(),
                ALT_STACK_SIZE * 2,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(raw, libc::MAP_FAILED, "sigaltstack alloc failed");
            let base = (raw as usize).next_multiple_of(ALT_STACK_SIZE);

            // The trampoline reads these two words before touching anything
            // that could depend on TLS.
            let mut fs_base: u64 = 0;
            arch_prctl(ARCH_GET_FS, &mut fs_base as *mut u64 as libc::c_ulong);
            (base as *mut u32).write(ALT_STACK_MAGIC);
            ((base + 8) as *mut u64).write(fs_base);
            ((base + ALT_STACK_PKRU_ARMED) as *mut u32).write(0);
            HOST_FS.with(|f| f.set(fs_base));

            let ss = libc::stack_t {
                ss_sp: base as *mut c_void,
                ss_flags: 0,
                ss_size: ALT_STACK_SIZE,
            };
            libc::sigaltstack(&ss, std::ptr::null_mut());
            ALT_STACK_RANGE.with(|r| r.set((raw as u64, (ALT_STACK_SIZE * 2) as u64)));
            // Also record it process-wide. `ALT_STACK_RANGE` is thread-local, so
            // it can only ever tell PKU isolation about *this* thread's stack --
            // but the signal handler is process-wide, and kvmu's helper threads
            // install their own. Tagging one of those breaks signal delivery on
            // that thread, which surfaces as a fault on the vCPU with a valid
            // RSP and no obvious connection to the thread at fault.
            ALL_ALT_STACKS
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((raw as u64, raw as u64 + (ALT_STACK_SIZE * 2) as u64));
        }
        ALT_STACK.with(|f| f.set(true));
    }

    /// Turn on Intel CPUID faulting so `cpuid` traps to us instead of exposing
    /// the host CPU. Returns false where the CPU or kernel lacks the feature, in
    /// which case the guest would observe host CPUID values.
    pub fn enable_cpuid_faulting(&mut self) -> bool {
        // Probe once here so a host without the feature is reported honestly,
        // then leave it disarmed until the guest is actually entered.
        let ok = Self::set_cpuid_faulting(true);
        Self::set_cpuid_faulting(false);
        self.cpuid_faulting = ok;
        ok
    }

    /// Turn CPUID faulting on or off for **this thread**.
    ///
    /// Two things make this fiddly, and both cost a boot to discover:
    ///
    /// * `ARCH_SET_CPUID` is per-thread, exactly like `sigaltstack`. Arming it
    ///   only where the vCPU was constructed leaves the thread that actually
    ///   runs the guest without it, and then every guest `cpuid` executes
    ///   natively and returns the **host's** CPU -- silently, because nothing
    ///   traps. The guest duly discovers AVX and an xstate layout kvmu never
    ///   agreed to.
    /// * It cannot simply be left on, because the VMM runs its own code on that
    ///   same thread between exits, and *its* `cpuid` would fault too. So it is
    ///   armed on guest entry and disarmed on VM exit, alongside the GS base.
    ///
    /// The argument is the CPUID *enable* bit, so 0 means "fault".
    fn set_cpuid_faulting(on: bool) -> bool {
        // SAFETY: ARCH_SET_CPUID only toggles a per-thread bit.
        unsafe { arch_prctl(ARCH_SET_CPUID, if on { 0 } else { 1 }) == 0 }
    }

    fn install_signal_handlers(&mut self) {
        Self::ensure_alt_stack();
        // SAFETY: registering process-wide handlers.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = kvmu_signal_trampoline as *const () as usize;
            // SA_RESTART so an asynchronous kick landing on the vCPU thread
            // while it is inside the VMM does not turn into a spurious EINTR
            // in code that never expected a signal.
            // NOTE: SA_NODEFER was tried here so that a fault taken *inside* the
            // handler would still reach it -- without it, a second SIGSEGV while
            // servicing the first is fatal with no handler call at all, which is
            // the "handler never entered" signature that has cost time more than
            // once. It is deliberately *not* set: it converts that immediate,
            // visible death into unbounded recursion that exhausts the
            // alternate stack instead, which is strictly harder to read. Turn it
            // on temporarily when a nested fault needs identifying.
            sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK | libc::SA_RESTART;
            libc::sigemptyset(&mut sa.sa_mask);
            // The kick must not nest inside a trap handler. Emulating a
            // privileged instruction mutates the register file in place, and a
            // kick arriving mid-emulation would build an interrupt frame from
            // half-updated state -- which showed up as the guest executing
            // garbage and dying on SIGILL. Faults are deliberately *not*
            // blocked: the delivery path writes the interrupt frame to the
            // guest stack and legitimately takes a shadow-MMU fault doing so.
            libc::sigaddset(&mut sa.sa_mask, KICK_SIGNAL);
            for sig in [
                libc::SIGSEGV,
                libc::SIGBUS,
                libc::SIGILL,
                libc::SIGSYS,
                libc::SIGFPE,
                libc::SIGTRAP,
                KICK_SIGNAL,
            ] {
                libc::sigaction(sig, &sa, std::ptr::null_mut());
            }
        }
    }

    /// Supply the value for a pending `in`, mirroring KVM's I/O completion.
    pub fn complete_io_in(&mut self, value: u32) {
        if let Some(p) = self.pending_io_in.take() {
            let mask = match p.size {
                1 => 0xff,
                2 => 0xffff,
                _ => 0xffff_ffff,
            };
            // Writes narrower than 32 bits preserve the upper bits of RAX; a
            // 32-bit write zero-extends, as on real hardware.
            self.regs.rax = if p.size == 4 {
                (value & mask) as u64
            } else {
                (self.regs.rax & !(mask as u64)) | (value & mask) as u64
            };
        }
    }

    /// Execute guest code until the guest traps in a way the VMM must handle.
    pub fn run(&mut self) -> Exit {
        // The guest may be entered from a different thread than the one that
        // created this vCPU, and the alternate signal stack is per-thread.
        Self::ensure_alt_stack();

        // Arm isolation here, not at creation: tagging must leave *this*
        // thread's alternate stack open, and this is the first moment it exists.
        if self.isolation_requested && self.isolation.is_none() {
            self.isolation_requested = false;
            match self.enable_pkey_isolation() {
                // Unconditional: this is a change in what the guest can reach,
                // and it was previously behind `debug_enabled()`, whose flag is
                // published later -- so the one line proving isolation engaged
                // never appeared, and an armed run looked exactly like an
                // unarmed one.
                Ok(n) => eprintln!("kvmu: PKU isolation armed, {n} mappings tagged"),
                Err(e) => eprintln!("kvmu: PKU isolation unavailable ({e}); continuing without"),
            }
        }

        // So is Syscall User Dispatch, and for the same reason as CPUID
        // faulting: arming it where the vCPU was *constructed* would leave the
        // thread that actually runs the guest without it, and then a guest
        // userspace `syscall` executes against the host kernel -- silently,
        // because nothing traps.
        if !self.sud_enabled {
            self.sud_enabled = enable_sud();
        }
        // Publish the debug flag here, in host context: the fault path reads it
        // from inside the signal handler, where `var_os` is not safe.
        init_debug_flag();

        let me: *mut Vcpu = self;
        CURRENT.with(|c| c.set(me));

        // SAFETY: the context dance below is the core of the design. `getcontext`
        // returns twice: once now, and once more when the signal handler copies
        // `host_ctx` over a guest `ucontext`, so we must distinguish the two with
        // a volatile flag that survives register restoration.
        unsafe {
            std::ptr::write_volatile(&mut self.returning, false);
            getcontext(&mut self.host_ctx);

            if std::ptr::read_volatile(&self.returning) {
                CURRENT.with(|c| c.set(std::ptr::null_mut()));
                // Hand the VMM its own memory back first: everything below
                // this point is VMM data.
                if let Some(iso) = self.isolation.as_ref() {
                    iso.allow();
                }
                // Hand GS back to the host, and let host code use `cpuid`
                // again, before any VMM code runs on this thread.
                Self::set_host_gs_base(0);
                Self::set_host_fs_base(HOST_FS.with(|f| f.get()));
                if self.cpuid_faulting {
                    Self::set_cpuid_faulting(false);
                }
                return self.pending_exit.take().unwrap_or(Exit::Interrupted);
            }

            // An interrupt raised while we were outside the guest is delivered
            // before re-entering it.
            self.try_deliver_interrupt();

            // The guest owns GS, and must not see the host CPU, for as long as
            // it is running.
            Self::set_host_gs_base(self.sregs.gs_base);
            Self::set_host_fs_base(self.sregs.fs_base);
            if self.cpuid_faulting {
                Self::set_cpuid_faulting(true);
            }

            // "vmenter": restore the complete guest register file and run.
            //
            // The PKRU value is passed in rather than installed here: the entry
            // asm must read `self.regs` *before* closing the key, because
            // `Regs` itself lives in VMM memory. `sigreturn` restores this value
            // when resuming the guest after a trap, since Linux saves PKRU in
            // the signal frame -- so only the exit path re-opens explicitly.
            let pkru = self.isolation.as_ref().map(|i| i.denied()).unwrap_or(0);
            IN_HANDLER.store(false, std::sync::atomic::Ordering::Relaxed);
            self.arm_sud();
            kvmu_guest_enter(&self.regs, pkru);
        }
    }

    /// Abandon the guest and resume in `run()`. This is the VM-exit path.
    ///
    /// We deliberately rewrite only the general-purpose registers of the trapped
    /// context, redirecting it to [`exit_trampoline`] on the host stack. Copying
    /// a whole glibc `ucontext` over the kernel's signal frame does not work:
    /// `sigreturn` validates `uc_mcontext.fpregs`, and a `getcontext` save area
    /// is not in the layout the kernel expects, so it faults on the way out.
    /// Leaving the kernel's own FP frame untouched sidesteps that entirely, and
    /// the trampoline then performs the `getcontext`/`setcontext` pair -- which
    /// *are* designed to match -- from ordinary user context.
    ///
    /// # Safety
    /// `uc` must be the live `ucontext` of the signal currently being handled.
    unsafe fn exit_to_host(&mut self, uc: *mut libc::ucontext_t, exit: Exit) {
        if debug_enabled() {
            eprintln!("kvmu: EXIT {exit:?} (guest rip={:#x})", self.regs.rip);
        }
        self.exits[ExitKind::of(&exit) as usize] += 1;
        if let Exit::Io { port, .. } = exit {
            *self.io_exits.entry(port).or_insert(0) += 1;
        }
        self.pending_exit = Some(exit);
        std::ptr::write_volatile(&mut self.returning, true);

        let host_rsp = self.host_ctx.uc_mcontext.gregs[libc::REG_RSP as usize] as u64;
        // Land well below the host frame (clear of the 128-byte red zone) and
        // present the alignment a function entry expects: RSP % 16 == 8, as if a
        // return address had just been pushed.
        let sp = ((host_rsp - 4096) & !0xfu64) - 8;

        let g = &mut (*uc).uc_mcontext.gregs;
        // Under PKU isolation the exit path must re-open the key *before* it
        // touches any VMM memory, and it cannot rely on the trampoline having
        // done so: `sigreturn` reinstalls the `PKRU` that was saved when the
        // signal was taken -- which is the *denied* value, because the guest was
        // running. The `wrpkru` in `kvmu_signal_trampoline` only covers the
        // handler itself.
        //
        // So pick the entry point here, where we already know whether isolation
        // is armed, rather than making the trampoline read a flag it could not
        // reach with the key shut. Measured: without this the exit faults with
        // `SEGV_PKUERR` on `call *GOT[setcontext]` -- the *first* VMM memory
        // `exit_trampoline` touches is its own GOT slot.
        g[libc::REG_RIP as usize] = if self.isolation.is_some() {
            kvmu_exit_trampoline_pku as *const () as libc::greg_t
        } else {
            exit_trampoline as *const () as libc::greg_t
        };
        g[libc::REG_RSP as usize] = sp as libc::greg_t;
        g[libc::REG_RDI as usize] = (self as *mut Vcpu) as libc::greg_t;
    }

    /// Attach a shadow MMU. From here on the guest runs paged: accesses to the
    /// window fault, get translated through the guest's own page tables, and are
    /// filled on demand.
    pub fn attach_shadow(&mut self, shadow: crate::mmu::Shadow) {
        self.shadow = Some(shadow);
    }

    pub fn shadow(&self) -> Option<&crate::mmu::Shadow> {
        self.shadow.as_ref()
    }

    pub fn shadow_mut(&mut self) -> Option<&mut crate::mmu::Shadow> {
        self.shadow.as_mut()
    }

    /// Try to service a host page fault out of the guest's page tables.
    ///
    /// This deliberately touches neither `self.regs` nor the `ucontext`: on a
    /// successful fill the trapped context is already correct, because the
    /// faulting instruction simply has to run again.
    ///
    /// # Safety
    /// `uc` must be the live `ucontext` for the current signal.
    unsafe fn service_fault(
        &mut self,
        uc: *mut libc::ucontext_t,
        addr: u64,
        allow_inject: bool,
    ) -> FaultOutcome {
        let Some(sh) = self.shadow.as_ref() else { return FaultOutcome::NotOurs };
        if !sh.contains(addr) {
            return FaultOutcome::NotOurs;
        }

        // The host CPU already classified the access for us: REG_ERR holds the
        // hardware page-fault error code, so we never have to decode the
        // faulting instruction to learn read vs write vs fetch.
        let err = (*uc).uc_mcontext.gregs[libc::REG_ERR as usize] as u64;
        let acc = crate::mmu::Access {
            write: err & 0x2 != 0,
            // Guest CPL, tracked across iret/sysret/syscall and interrupt
            // delivery. This is what makes user pages reachable from guest
            // userspace, and SMEP/SMAP meaningful for the guest kernel.
            user: self.cpl() == 3,
            fetch: err & 0x10 != 0,
        };

        // RFLAGS.AC suspends SMAP for this access. mmu::translate deliberately
        // leaves that override to its caller, which is here.
        let cr4 = if self.sregs.ac {
            self.sregs.cr4 & !CR4_SMAP
        } else {
            self.sregs.cr4
        };
        let w = crate::mmu::translate(
            &self.mem,
            self.sregs.cr0,
            self.sregs.cr3,
            cr4,
            self.sregs.efer,
            addr,
            acc,
        );

        if debug_enabled() {
            eprintln!(
                "kvmu: fault addr={addr:#x} acc={acc:?} cr0={:#x} cr3={:#x} cr4={:#x} \
                 efer={:#x} rip={:#x} slots={} walk={w:?}",
                self.sregs.cr0,
                self.sregs.cr3,
                self.sregs.cr4,
                self.sregs.efer,
                self.regs.rip,
                self.mem.slots().len(),
            );
        }

        match w {
            Ok(w) => {
                // Translation succeeded but the frame is not RAM: this is an
                // MMIO access. An in-kernel device handles it in place; anything
                // else goes out to the VMM.
                if !self.mem.is_ram(w.gpa) {
                    if self.lapic.is_some()
                        && (crate::lapic::LAPIC_BASE
                            ..crate::lapic::LAPIC_BASE + crate::lapic::LAPIC_SIZE)
                            .contains(&w.gpa)
                    {
                        return self.device_access(Device::Lapic, w.gpa - crate::lapic::LAPIC_BASE, addr);
                    }
                    if self.ioapic.is_some() && crate::ioapic::IoApic::claims(w.gpa) {
                        return self.device_access(
                            Device::IoApic,
                            w.gpa - crate::ioapic::IOAPIC_BASE,
                            addr,
                        );
                    }
                    return self.mmio_exit(w.gpa, addr);
                }
                match sh.fill(addr, &w) {
                    Ok(()) => {
                        self.shadow_fills += 1;
                        return FaultOutcome::Filled;
                    }
                    Err(e) => {
                        if debug_enabled() {
                            eprintln!("kvmu: fill({addr:#x}) failed: {e}");
                        }
                    }
                }
                self.sregs.cr2 = addr;
                FaultOutcome::Exit(Exit::Fault { addr, rip: self.regs.rip })
            }
            Err(crate::mmu::WalkError::PageFault(error_code)) => {
                // The guest's own page tables refuse this access, so the fault
                // belongs to the guest. Real KVM lets hardware vector it through
                // the guest IDT; we do it in software. A guest with no IDT yet
                // (early boot, or a test harness) gets the exit instead.
                self.sregs.cr2 = addr;
                if allow_inject && self.inject_exception(14, Some(error_code)).is_ok() {
                    return FaultOutcome::Injected;
                }
                FaultOutcome::Exit(Exit::PageFault { gva: addr, error_code })
            }
            Err(_) => FaultOutcome::Exit(Exit::Fault { addr, rip: self.regs.rip }),
        }
    }

    /// Program the real GS base so guest `%gs:` accesses resolve natively.
    ///
    /// `arch_prctl` is a syscall, but it only runs on a guest entry or a
    /// `swapgs`, never per memory access. The host supports `fsgsbase`, so
    /// `wrgsbase` would avoid the syscall entirely -- worth doing once there is
    /// a boot to measure.
    /// Give the guest the real FS base, or hand the host's back.
    ///
    /// FS is where the *host's* TLS lives, which is why this was tracked but
    /// never applied: the first libc call in the signal handler would fault.
    /// That is now safe, because `kvmu_signal_trampoline` restores the host base
    /// from the alternate stack in RIP-relative asm before any Rust runs.
    ///
    /// It is not optional for userspace: musl reads its thread pointer from
    /// `%fs:0` and compares it against the value it installed, executing `hlt`
    /// when they disagree -- which is exactly how `/init` was dying.
    fn set_host_fs_base(v: u64) {
        // `wrfsbase` rather than `arch_prctl`: unprivileged, one instruction,
        // and -- the point -- no syscall for a signal to land on. The host has
        // `fsgsbase` (§3), which this design already relies on.
        // SAFETY: writes this thread's FS base and nothing else.
        unsafe { core::arch::asm!("wrfsbase {}", in(reg) v, options(nostack, preserves_flags)) };
    }

    fn set_host_gs_base(v: u64) {
        // SAFETY: ARCH_SET_GS only changes this thread's GS base, which host
        // userspace does not use.
        unsafe { arch_prctl(ARCH_SET_GS, v as libc::c_ulong) };
    }

    /// Resolve a decoded memory operand against the current register file.
    ///
    /// `next_rip` is the address of the following instruction, which is what
    /// RIP-relative addressing is measured from.
    fn effective_address(&self, m: &crate::decode::MemOperand, next_rip: u64) -> u64 {
        if m.rip_relative {
            return next_rip.wrapping_add(m.disp as i64 as u64);
        }
        let base = m.base.map(|r| self.regs.get(r)).unwrap_or(0);
        let index = m.index.map(|r| self.regs.get(r)).unwrap_or(0);
        base.wrapping_add(index.wrapping_mul(m.scale as u64))
            .wrapping_add(m.disp as i64 as u64)
    }

    /// Read `size` bytes at a guest *linear* address, through the guest's own
    /// page tables.
    fn read_linear(&self, gva: u64, size: u8) -> Result<u64, InjectError> {
        let w = crate::mmu::translate(
            &self.mem,
            self.sregs.cr0,
            self.sregs.cr3,
            self.sregs.cr4,
            self.sregs.efer,
            gva,
            crate::mmu::Access::READ,
        )
        .map_err(|_| InjectError::Unmapped(gva))?;
        self.mem.read_int(w.gpa, size).map_err(|_| InjectError::Unmapped(gva))
    }

    /// Write `size` bytes at a guest *linear* address, through the guest's own
    /// page tables.
    fn write_linear(&self, gva: u64, size: u8, value: u64) -> Result<(), InjectError> {
        let w = crate::mmu::translate(
            &self.mem,
            self.sregs.cr0,
            self.sregs.cr3,
            self.sregs.cr4,
            self.sregs.efer,
            gva,
            crate::mmu::Access::WRITE,
        )
        .map_err(|_| InjectError::Unmapped(gva))?;
        self.mem.write_int(w.gpa, size, value).map_err(|_| InjectError::Unmapped(gva))
    }

    /// Deliver `vector` through the guest's own IDT, exactly as hardware would.
    ///
    /// Guest kernel code runs in host ring 3, so a guest-kernel exception is a
    /// *same-privilege* event: there is no stack switch and no TSS lookup, just
    /// the frame pushed on the current guest stack.
    ///
    /// The frame matches the 64-bit layout the guest's handler expects, ending
    /// with the error code where the vector has one:
    /// ```text
    ///   higher   SS
    ///            RSP
    ///            RFLAGS
    ///            CS
    ///            RIP
    ///   RSP ->   error code   (only for #DF #TS #NP #SS #GP #PF #AC ...)
    /// ```
    pub fn inject_exception(
        &mut self,
        vector: u8,
        error_code: Option<u32>,
    ) -> Result<(), InjectError> {
        if debug_enabled() {
            eprintln!(
                "kvmu: INJECT vector={vector} err={error_code:?} at rip={:#x} cr2={:#x}",
                self.regs.rip, self.sregs.cr2
            );
        }
        self.deliver_vector(vector, error_code)?;
        self.injected_exceptions += 1;
        Ok(())
    }

    /// A clone of this vCPU's device-interrupt line, for an `irqfd` poller.
    pub fn gsi_line(&self) -> GsiLine {
        self.gsi.clone()
    }

    /// A clone of this vCPU's interrupt line, for a timer thread or irqchip.
    pub fn irq_line(&self) -> IrqLine {
        self.irq.clone()
    }

    /// Put the VMM's memory behind a protection key, so the guest cannot read
    /// or write it.
    ///
    /// Must be called *after* the shadow window and arena exist, because those
    /// are precisely what has to stay reachable. Everything else this process
    /// has mapped -- kvmu's and the VMM's code, heap, stacks and globals -- is
    /// tagged, and the key is closed for the duration of every guest run.
    ///
    /// Returns the number of mappings tagged. `Err` means the host lacks PKU;
    /// the caller may carry on without isolation, which is what kvmu did before
    /// this existed.
    ///
    /// **Process-wide.** Tagging walks `/proc/self/maps`, so it affects every
    /// thread, not just this vCPU. Only the closing of the key (`PKRU`) is
    /// per-thread. A process hosting more than one vCPU must therefore arm this
    /// once, with every vCPU's window in `keep_open`.
    pub fn enable_pkey_isolation(&mut self) -> std::io::Result<usize> {
        // Prefer the key allocated in `Kvm::new()` while the VMM was still
        // single-threaded. Allocating a fresh one here would succeed and then
        // kill every thread the VMM has spawned since, because `pkey_alloc`
        // opens the key only for the calling thread.
        let iso = match crate::pkey::early() {
            Some(iso) => iso,
            None => crate::pkey::GuestIsolation::new()?,
        };

        // Everything the guest legitimately touches, plus the one piece of VMM
        // memory the trap path needs before it can re-open the key.
        let mut keep = vec![(self.arena.base(), self.arena.base() + self.arena.len() as u64)];
        if let Some(sh) = self.shadow.as_ref() {
            keep.push((sh.base(), sh.base() + sh.len()));
        }
        // Every alternate signal stack in the process, not just this thread's.
        keep.extend(ALL_ALT_STACKS.lock().unwrap_or_else(|e| e.into_inner()).iter().copied());

        // The host stack this vCPU runs on. `Vcpu::run` parks a `ucontext` here
        // and every VM exit returns through `setcontext`, so tagging it breaks
        // the *exit* path -- which presents as a fault in the signal trampoline
        // with a perfectly valid RSP, nowhere near the code that is at fault.
        // Bisecting `KVMU_ISOLATE_SKIP` is what found it.
        if let Some((lo, hi)) = crate::pkey::current_stack_range() {
            keep.push((lo, hi));
        }

        // Note the Syscall User Dispatch selector is *not* listed here. It has
        // to stay reachable too, but it lives inside kvmu's data segment, and
        // `keep_open` skips whole mappings -- naming it here would leave the
        // entire `.data`/`.bss` untagged. It is punched out individually below.

        // SAFETY: `keep` names the arena, the shadow window and this thread's
        // alternate signal stack, which is everything the trap path touches
        // before `wrpkru` re-opens the key.
        let tagged = unsafe { iso.tag_vmm_memory(&keep)? };


        // Re-open the one page the *kernel* has to reach: the Syscall User
        // Dispatch selector.
        //
        // SUD makes the kernel read this byte on **every syscall** to decide
        // whether to allow it or raise SIGSYS, and kernel access to user memory
        // honours PKRU -- the same property `pkey.rs`'s own `readable()` test
        // relies on. Leave it tagged and the first syscall taken while the key
        // is closed dies in `do_syscall_user_dispatch` via `force_fatal_sig`,
        // which surfaces as SIGSEGV with `si_code = SI_KERNEL` and
        // `si_addr = 0`. That is a #GP's signature, not a PKU violation's, so
        // it sends you hunting a privileged instruction that does not exist.
        // The signal trampoline also stores to it before reaching `wrpkru` on
        // the path where the key is not armed.
        //
        // Done after tagging rather than via `keep_open` so only this page is
        // reopened instead of the whole segment it sits in. It leaks nothing:
        // the byte holds the ALLOW/BLOCK flag the guest's own syscalls already
        // drive.
        // SAFETY: our own data segment, re-protected with the default key.
        unsafe {
            let page = (&SUD_SELECTOR as *const _ as u64) & !0xfff;
            if libc::syscall(
                libc::SYS_pkey_mprotect,
                page as usize,
                0x1000usize,
                (libc::PROT_READ | libc::PROT_WRITE) as usize,
                0usize,
            ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
        }

        self.arm_isolation(iso);
        Ok(tagged)
    }

    /// Close an already-prepared key around every guest run, without tagging
    /// anything.
    ///
    /// Separated from [`enable_pkey_isolation`] because tagging is process-wide
    /// while `PKRU` is per-thread: a caller that wants to protect one specific
    /// range, or that manages tagging itself, needs the second half only.
    pub fn arm_isolation(&mut self, iso: crate::pkey::GuestIsolation) {
        // Both paths need telling, and they read from different places: guest
        // entry from a global (key still open), the trap path from the untagged
        // alternate stack (key closed).
        // SAFETY: single words, read by asm on every entry and every trap.
        unsafe {
            kvmu_pkru_armed = 1;
            let (alt_base, alt_len) = ALT_STACK_RANGE.with(|r| r.get());
            assert!(alt_len != 0, "isolation must be armed on the thread that runs the guest");
            let base = (alt_base as usize).next_multiple_of(ALT_STACK_SIZE);
            ((base + ALT_STACK_PKRU_ARMED) as *mut u32).write(1);
        }
        self.isolation = Some(iso);
    }

    /// Ask for isolation to be armed the first time this vCPU runs.
    ///
    /// Deferred rather than immediate because [`enable_pkey_isolation`] must run
    /// on the thread that will enter the guest.
    pub fn request_pkey_isolation(&mut self) {
        self.isolation_requested = true;
    }

    /// One-line-per-category summary of where the vCPU's time went.
    ///
    /// Exits are the expensive events: each unwinds to `run()` and back, where
    /// an emulated instruction returns through `sigreturn` without ever leaving
    /// the kernel's signal path. Counting them separately is what makes a
    /// wall-clock gap attributable instead of a guess.
    pub fn stats(&self) -> String {
        let total: u64 = self.exits.iter().sum();
        // Calibrate the TSC against the monotonic clock, so handler time can be
        // quoted in seconds and compared against wall time directly.
        let hz = {
            let t0 = rdtsc();
            let w0 = std::time::Instant::now();
            std::thread::sleep(std::time::Duration::from_millis(20));
            let dt = rdtsc() - t0;
            (dt as f64 / w0.elapsed().as_secs_f64()) as u64
        };
        let secs = self.handler_cycles as f64 / hz as f64;
        let mut out = format!(
            "kvmu stats: exits={total} emulated={} fills={} exc={} irq={}\n\
             kvmu time:  {} traps, {:.3}s in handler ({:.2} us/trap)\n",
            self.emulated_insns, self.shadow_fills, self.injected_exceptions,
            self.injected_interrupts,
            self.handler_traps, secs,
            secs * 1e6 / self.handler_traps.max(1) as f64,
        );
        for (i, n) in self.exits.iter().enumerate() {
            if *n > 0 {
                out += &format!("  exit {:<10} {n:>8}\n", ExitKind::NAMES[i]);
            }
        }
        let mut insns: Vec<_> = self.insn_counts.iter().collect();
        insns.sort_by_key(|(_, n)| std::cmp::Reverse(**n));
        for (name, n) in insns.into_iter().take(10) {
            out += &format!("  insn {name:<14} {n:>8}\n");
        }
        let mut ports: Vec<_> = self.io_exits.iter().collect();
        ports.sort_by_key(|(_, n)| std::cmp::Reverse(**n));
        for (port, n) in ports.into_iter().take(6) {
            out += &format!("  port {port:#06x}   {n:>8}\n");
        }
        out
    }

    pub fn isolation(&self) -> Option<&crate::pkey::GuestIsolation> {
        self.isolation.as_ref()
    }

    /// Attach an in-kernel local APIC wired to this vCPU's interrupt line.
    pub fn attach_lapic(&mut self) {
        self.lapic = Some(crate::lapic::Lapic::new(self.irq.clone()));
    }

    pub fn lapic(&mut self) -> Option<&mut crate::lapic::Lapic> {
        self.lapic.as_mut()
    }

    /// Attach the legacy 8254 PIT and 8259 PIC pair. `KVM_CREATE_PIT2` is one of
    /// the capabilities Firecracker requires.
    pub fn attach_legacy_timer(&mut self) {
        self.pit = Some(crate::pit::Pit::new());
        self.pic = Some(crate::pic::Pic::new());
    }

    /// Attach the I/O APIC, which routes device GSIs to vectors.
    pub fn attach_ioapic(&mut self) {
        self.ioapic = Some(crate::ioapic::IoApic::new(self.irq.clone()));
    }

    pub fn ioapic(&mut self) -> Option<&mut crate::ioapic::IoApic> {
        self.ioapic.as_mut()
    }

    /// Assert a device interrupt line. This is what `irqfd` will drive.
    pub fn raise_gsi(&mut self, gsi: usize) -> Option<u8> {
        self.ioapic.as_mut()?.raise(gsi)
    }

    pub fn pit(&mut self) -> Option<&mut crate::pit::Pit> {
        self.pit.as_mut()
    }
    pub fn pic(&mut self) -> Option<&mut crate::pic::Pic> {
        self.pic.as_mut()
    }

    /// Service a port-I/O access with an in-kernel device, if one claims it.
    ///
    /// Returns the value read, or `None` when no device owns the port and the
    /// access has to become a `KVM_EXIT_IO` for the VMM to handle.
    fn legacy_io(&mut self, port: u16, write: Option<u8>) -> Option<u8> {
        let now = self.clock_ns;

        // Port 0x80 is the POST/delay port. No device lives there: Linux writes
        // it from `outb_p()` purely to burn an I/O cycle, which it does around
        // every PIC and PIT access. Real KVM absorbs it in-kernel, so a VMM
        // never sees one; kvmu was surfacing all of them, which cost 534 exits
        // in one boot and made Firecracker log an error for each
        // ("IO write @ 0x80 failed: MissingAddressRange"). Reads return the
        // usual float value.
        if port == 0x80 {
            return Some(if write.is_some() { 0 } else { 0xff });
        }
        if self.pit.is_some() && crate::pit::Pit::claims(port) {
            let pit = self.pit.as_mut().unwrap();
            return match write {
                Some(v) => {
                    pit.write(port, v, now);
                    Some(0)
                }
                None => Some(pit.read(port, now)),
            };
        }
        if self.pic.is_some() && crate::pic::Pic::claims(port) {
            let pic = self.pic.as_mut().unwrap();
            return match write {
                Some(v) => {
                    pic.write(port, v);
                    Some(0)
                }
                None => Some(pic.read(port)),
            };
        }
        None
    }

    /// Advance the LAPIC clock and let its timer fire. The VMM calls this from
    /// its run loop or a timer thread; a raised vector lands on the IrqLine and
    /// is delivered at the vCPU's next delivery point.
    pub fn advance_clock(&mut self, now_ns: u64) -> Option<u8> {
        self.clock_ns = now_ns;

        // Route anything an `irqfd` poller asserted since we last looked. It can
        // only set a bit -- turning a GSI into a vector needs an irqchip, and
        // those are ours.
        //
        // It has to go to *both* controllers for the same reason the PIT tick
        // does: which one is listening depends on how the guest was booted. A
        // guest that parsed ACPI is in symmetric I/O mode on the I/O APIC; one
        // booted with `acpi=off` is in virtual-wire mode on the 8259, and a
        // device interrupt offered only to the I/O APIC is simply never
        // delivered -- the guest's first block request hangs for ever.
        let mut pending = self.gsi.take();
        while pending != 0 {
            let gsi = pending.trailing_zeros();
            pending &= pending - 1;
            self.raise_gsi(gsi as usize);
            if gsi < 16 {
                if let Some(pic) = self.pic.as_mut() {
                    pic.raise(gsi as u8);
                }
            }
        }

        // The 8254's channel-0 output is wired to *both* interrupt controllers,
        // and which one is listening depends on how far the guest has got:
        // early boot runs the 8259 in virtual-wire mode, and once the guest has
        // parsed the MADT it masks the PIC and routes the same line through the
        // I/O APIC ("Switch to symmetric I/O mode setup"). Feeding only the PIC
        // means the tick simply stops once the guest switches over.
        let tick = self.pit.as_mut().is_some_and(|pit| pit.poll_irq0(now_ns));
        if tick {
            if let Some(pic) = self.pic.as_mut() {
                pic.raise(0);
            }
            // GSI 0 is the pin the PIT is wired to; GSI 2 is where the ACPI
            // interrupt source override conventionally moves it. A masked
            // redirection entry yields nothing, so offering both is safe.
            for gsi in [0usize, 2] {
                if let Some(v) = self.ioapic.as_mut().and_then(|io| io.raise(gsi)) {
                    self.irq.raise(v);
                    return Some(v);
                }
            }
        }
        if let Some(pic) = self.pic.as_mut() {
            if let Some(vector) = pic.acknowledge() {
                self.irq.raise(vector);
                return Some(vector);
            }
        }

        self.lapic.as_mut()?.tick(now_ns)
    }

    /// The guest's interrupt flag, from whichever side owns it.
    ///
    /// Once the guest has published a paravirt IF word, that word *is* the IF:
    /// the guest writes it directly from `arch_local_irq_disable()` and friends
    /// without trapping, so kvmu's own copy would go stale immediately. Before
    /// the handshake -- and for a guest that never does one -- `cli`/`sti`
    /// interception keeps `sregs.interrupts_enabled` correct.
    pub fn irq_enabled(&self) -> bool {
        match self.pv_irq_gpa {
            Some(gpa) => match self.mem.read_int(gpa, 8) {
                Ok(v) => v != 0,
                // An unmapped word means the guest published a bad address;
                // fall back rather than wedging interrupts forever.
                Err(_) => self.sregs.interrupts_enabled,
            },
            None => self.sregs.interrupts_enabled,
        }
    }

    /// The ring the guest is in.
    ///
    /// Read from the paravirt word when the guest has published one, because
    /// the transition into ring 3 **cannot be observed from outside**: the guest
    /// gets there with an `iretq` whose target CS has RPL 3, and that does not
    /// fault when the host CPL is already 3. `sregs.cpl` is the fallback for a
    /// guest that never does the handshake, and is kept in step for transitions
    /// kvmu performs itself.
    pub fn cpl(&self) -> u8 {
        match self.pv_irq_gpa {
            // Ring 3 requires *both*: the guest kernel has declared it is on its
            // way out, and it has actually swapped to the user GS. Between those
            // two it is still running kernel code on the kernel stack.
            Some(gpa) => match self.mem.read_int(gpa + 16, 8) {
                Ok(v) if v == 3 && self.sregs.user_gs => 3,
                Ok(_) => 0,
                Err(_) => self.sregs.cpl,
            },
            None => self.sregs.cpl,
        }
    }

    /// Record a ring change kvmu performs itself -- interrupt delivery out of
    /// ring 3, or a reflected `syscall`. The guest publishes the other
    /// direction from its own entry/exit hooks.
    fn set_cpl(&mut self, v: u8) {
        self.sregs.cpl = v;
        if let Some(gpa) = self.pv_irq_gpa {
            let _ = self.mem.write_int(gpa + 16, 8, v as u64);
        }
    }

    /// Set the guest's interrupt flag on both sides.
    pub fn set_irq_enabled(&mut self, on: bool) {
        self.sregs.interrupts_enabled = on;
        if let Some(gpa) = self.pv_irq_gpa {
            let _ = self.mem.write_int(gpa, 8, on as u64);
        }
    }

    /// Publish whether kvmu is holding an interrupt it could not deliver.
    ///
    /// Re-enabling interrupts is now a plain store in the guest, which does not
    /// trap -- so without this kvmu would never get a chance to deliver what it
    /// held off. The guest checks this word after enabling and executes `sti`
    /// (which does trap) only when something is actually waiting, keeping the
    /// common path free of exits.
    fn set_irq_pending(&mut self, pending: bool) {
        if let Some(gpa) = self.pv_irq_gpa {
            let _ = self.mem.write_int(gpa + 8, 8, pending as u64);
        }
    }

    /// Deliver a pending interrupt if the guest is willing to take one.
    ///
    /// Returns true when guest state changed, i.e. RIP now points at the guest's
    /// handler and the caller must write the registers back.
    fn try_deliver_interrupt(&mut self) -> bool {
        if !self.irq_enabled() {
            // Nothing can go in now, so leave a note for the guest's next
            // irq-enable to trip over.
            let waiting = self.irq.highest().is_some();
            self.set_irq_pending(waiting);
            return false;
        }
        let Some(v) = self.irq.highest() else {
            self.set_irq_pending(false);
            return false;
        };
        // An interrupt uses the same frame as an exception, minus the error
        // code; the vector comes from the irqchip rather than from a fault.
        if self.deliver_vector(v, None).is_ok() {
            self.irq.clear(v);
            self.injected_interrupts += 1;
            self.last_vector = Some(v);
            // Anything still queued has to wait for the handler to finish.
            let waiting = self.irq.highest().is_some();
            self.set_irq_pending(waiting);
            return true;
        }
        false
    }

    fn deliver_vector(
        &mut self,
        vector: u8,
        error_code: Option<u32>,
    ) -> Result<(), InjectError> {
        let idx = vector as u64 * 16;
        if self.sregs.idt_limit < 15 || idx + 15 > self.sregs.idt_limit as u64 {
            return Err(InjectError::NoGate(vector));
        }
        let base = self.sregs.idt_base + idx;
        let lo = self.read_linear(base, 8)?;
        let hi = self.read_linear(base + 8, 8)?;

        let type_attr = ((lo >> 40) & 0xff) as u8;
        if type_attr & 0x80 == 0 {
            return Err(InjectError::NotPresent(vector));
        }
        let ist = ((lo >> 32) & 0x7) as u8;
        if ist != 0 {
            // An IST gate switches to a stack named by the TSS, which we do not
            // model yet. Linux uses IST only for #DF/#NMI/#MC/#DB.
            return Err(InjectError::IstUnsupported(vector));
        }
        let offset =
            (lo & 0xffff) | (((lo >> 48) & 0xffff) << 16) | ((hi & 0xffff_ffff) << 32);

        // Neither of the guest's virtual flags is ever in the real RFLAGS, so
        // both have to be spliced into the value the handler sees.
        //
        // AC matters as much as IF here, and for a reason that is easy to miss:
        // Linux's own #PF handler treats "SMAP enabled, supervisor access, and
        // RFLAGS.AC clear" as a SMAP violation and oopses *without even looking
        // for an exception-table entry*. A `clear_user()` fault delivered with
        // AC clear therefore kills the guest instead of being fixed up -- which
        // is precisely how `padzero()` died while loading `/init`.
        let pushed_rflags = (self.regs.rflags & !(RFLAGS_IF | RFLAGS_AC))
            | if self.irq_enabled() { RFLAGS_IF } else { 0 }
            | if self.sregs.ac { RFLAGS_AC } else { 0 };

        // Hardware aligns RSP to 16 bytes before pushing an interrupt frame.
        // Coming from ring 3 it *also* switches stacks first, to RSP0 from the
        // TSS -- the guest kernel's entry code assumes it is already on the
        // kernel stack and would scribble over the user stack otherwise.
        let old_rsp = self.regs.rsp;
        let from_user = self.cpl() == 3;

        // The CS/SS pushed for a fault taken in ring 3 must carry RPL 3.
        //
        // `sregs.cs` cannot be trusted here: the guest reaches userspace with an
        // `iretq` that does not trap, so it still holds the *kernel* selector.
        // Pushing that made the frame look like a kernel-mode fault, and Linux's
        // `error_entry` tests exactly that bit (`testb $3, CS+8(%rsp)`) to decide
        // whether to `swapgs`. It skipped the swap, so `exc_page_fault` ran with
        // the *user* GS base still live and faulted on its first per-CPU access
        // -- over and over, until the entry stack overflowed into the read-only
        // GDT guard page below it.
        //
        // STAR is where the guest itself keeps the user selectors: `sysret`
        // loads CS from STAR[63:48]+16 and SS from +8, both with RPL 3.
        let (old_cs, old_ss) = if from_user {
            let star = self.msrs.get(&MSR_STAR).copied().unwrap_or(0);
            let base = ((star >> 48) & 0xffff) as u16;
            (base.wrapping_add(16) | 3, base.wrapping_add(8) | 3)
        } else {
            (self.sregs.cs, self.sregs.ss)
        };
        if from_user {
            if self.sregs.tr_base == 0 {
                return Err(InjectError::NoTss);
            }
            // Enter ring 0 *before* touching the TSS or pushing the frame.
            // Hardware switches privilege first, so every one of those accesses
            // is a supervisor access -- and the TSS and the kernel stack are
            // both supervisor-only pages. Doing it afterwards meant the pushes
            // were checked as *user* accesses and the injection failed with a
            // permission violation on the entry stack.
            self.set_cpl(0);
            self.sregs.ss = 0;
        }
        let mut rsp = if from_user {
            let rsp0 = self.read_linear(self.sregs.tr_base + 4, 8);
            if debug_enabled() {
                eprintln!(
                    "kvmu: RING3 vector={vector} tr_base={:#x} rsp0={rsp0:x?} user_rsp={old_rsp:#x} rip={:#x}",
                    self.sregs.tr_base, self.regs.rip
                );
            }
            rsp0? & !0xf
        } else {
            old_rsp & !0xf
        };
        let mut push = |v: u64, me: &Self| -> Result<(), InjectError> {
            rsp -= 8;
            me.write_linear(rsp, 8, v)
        };
        push(old_ss as u64, self)?;
        push(old_rsp, self)?;
        push(pushed_rflags, self)?;
        push(old_cs as u64, self)?;
        push(self.regs.rip, self)?;
        if let Some(ec) = error_code {
            push(ec as u64, self)?;
        }

        self.regs.rsp = rsp;
        self.regs.rip = offset;
        self.sregs.cs = (lo >> 16) as u16;

        // TF/RF/NT are cleared on delivery; an interrupt gate (type 0xE) also
        // masks interrupts, a trap gate (0xF) does not.
        self.regs.rflags &= !(RFLAGS_TF | RFLAGS_RF | RFLAGS_NT);
        if type_attr & 0xf == 0xE {
            self.set_irq_enabled(false);
        }
        Ok(())
    }

    /// Emulate a far return: pop RIP and CS off the guest stack.
    ///
    /// The guest uses this to enter its own code segment after loading its own
    /// GDT. There is no privilege change to model -- guest kernel code runs at
    /// host CPL 3 throughout -- so recording the selector and jumping is the
    /// whole of it.
    fn emulate_lret(&mut self, size: u8) -> Result<(), InjectError> {
        let rsp = self.regs.rsp;
        let rip = self.read_linear(rsp, size)?;
        let cs = self.read_linear(rsp + size as u64, size)?;
        self.regs.rip = rip;
        self.regs.rsp = rsp + 2 * size as u64;
        self.sregs.cs = cs as u16;
        Ok(())
    }

    /// Emulate `iretq`: undo [`inject_exception`].
    ///
    /// The handler is responsible for having removed any error code first, as
    /// Linux's entry code does, so exactly five quadwords are popped.
    fn emulate_iret(&mut self) -> Result<(), InjectError> {
        let mut rsp = self.regs.rsp;
        let mut pop = |me: &Self| -> Result<u64, InjectError> {
            let v = me.read_linear(rsp, 8)?;
            rsp += 8;
            Ok(v)
        };
        let rip = pop(self)?;
        let cs = pop(self)?;
        let rflags = pop(self)?;
        let new_rsp = pop(self)?;
        let ss = pop(self)?;

        self.regs.rip = rip;
        self.regs.rsp = new_rsp;
        self.sregs.cs = cs as u16;
        self.sregs.ss = ss as u16;
        // AC is virtual, so restore it from the frame the same way IF is.
        self.sregs.ac = rflags & RFLAGS_AC != 0;
        // The selector's RPL is what says which ring we are returning to; this
        // is the guest kernel's normal route back out to userspace.
        let new_cpl = (cs & 3) as u8;
        if new_cpl != self.sregs.cpl && debug_enabled() {
            eprintln!(
                "kvmu: IRET cpl {} -> {new_cpl} rip={rip:#x} rsp={new_rsp:#x} cs={cs:#x} ss={ss:#x}",
                self.sregs.cpl
            );
        }
        self.sregs.cpl = new_cpl;
        self.set_irq_enabled(rflags & RFLAGS_IF != 0);
        // Only the flags ring 3 may actually set are restored into the real
        // RFLAGS the guest runs with; IF and IOPL are the host's.
        self.regs.rflags = (rflags & RFLAGS_GUEST_SETTABLE) | 0x2;
        Ok(())
    }

    /// Service an in-kernel device register access without ever leaving kvmu.
    ///
    /// # Safety
    /// Must be called from the fault path, where `self.regs` holds guest state.
    unsafe fn device_access(&mut self, which: Device, off: u64, gva: u64) -> FaultOutcome {
        let rip = self.regs.rip;
        let mut bytes = [0u8; 16];
        let n = self.peek_code(rip, &mut bytes);
        let Some(m) = crate::decode::decode_mem_access(&bytes[..n]) else {
            self.sregs.cr2 = gva;
            return FaultOutcome::Exit(Exit::Fault { addr: gva, rip });
        };

        self.emulated_insns += 1;
        self.regs.rip = rip + m.len as u64;
        let now = self.clock_ns;

        if m.write {
            let raw = m.imm.unwrap_or_else(|| self.regs.get(m.reg));
            let value = truncate(raw, m.size);
            match which {
                Device::Lapic => {
                    self.lapic.as_mut().unwrap().write(off, m.size, value, now);
                    // A LAPIC EOI also releases any level-triggered I/O APIC
                    // line carrying that vector; without this a level device
                    // would interrupt exactly once and then go silent forever.
                    if off == crate::lapic::reg::EOI {
                        if let (Some(v), Some(io)) = (self.last_vector, self.ioapic.as_mut()) {
                            io.eoi(v);
                        }
                    }
                }
                Device::IoApic => self.ioapic.as_mut().unwrap().write(off, m.size, value),
            }
        } else {
            let v = match which {
                Device::Lapic => self.lapic.as_mut().unwrap().read(off, m.size, now),
                Device::IoApic => self.ioapic.as_mut().unwrap().read(off, m.size),
            };
            let v = if m.sign_extend { sign_extend(v, m.size) } else { truncate(v, m.size) };
            self.write_gpr(m.reg, v, m.dst_size);
        }
        FaultOutcome::Emulated
    }

    /// Turn a fault on a non-RAM guest frame into `KVM_EXIT_MMIO`.
    ///
    /// RIP is advanced here, for both loads and stores, because KVM's contract
    /// is that the instruction has already retired by the time the VMM sees the
    /// exit. A load's result is applied later by [`complete_mmio_read`].
    ///
    /// # Safety
    /// Must be called from the fault path, where `self.regs` holds guest state.
    unsafe fn mmio_exit(&mut self, gpa: u64, gva: u64) -> FaultOutcome {
        let rip = self.regs.rip;
        let mut bytes = [0u8; 16];
        let n = self.peek_code(rip, &mut bytes);
        let Some(m) = crate::decode::decode_mem_access(&bytes[..n]) else {
            // An access we cannot decode. Reporting it beats guessing at the
            // semantics of an instruction we do not understand.
            self.sregs.cr2 = gva;
            return FaultOutcome::Exit(Exit::Fault { addr: gva, rip });
        };

        self.emulated_insns += 1;
        self.regs.rip = rip + m.len as u64;

        if m.write {
            let raw = m.imm.unwrap_or_else(|| self.regs.get(m.reg));
            let value = truncate(raw, m.size);
            FaultOutcome::Exit(Exit::Mmio { gpa, size: m.size, write: true, value })
        } else {
            self.pending_mmio_read = Some(m);
            FaultOutcome::Exit(Exit::Mmio { gpa, size: m.size, write: false, value: 0 })
        }
    }

    /// Supply the value read by a pending MMIO load, mirroring KVM's protocol
    /// where the VMM fills in `kvm_run.mmio.data` before the next `KVM_RUN`.
    pub fn complete_mmio_read(&mut self, value: u64) {
        let Some(m) = self.pending_mmio_read.take() else { return };
        let v = if m.sign_extend {
            sign_extend(value, m.size)
        } else {
            truncate(value, m.size)
        };
        self.write_gpr(m.reg, v, m.dst_size);
    }

    /// Write a GPR with x86-64's operand-size rules: 8- and 16-bit writes
    /// preserve the upper bits, a 32-bit write zero-extends to 64.
    fn write_gpr(&mut self, reg: u8, value: u64, dst_size: u8) {
        let old = self.regs.get(reg);
        let v = match dst_size {
            1 => (old & !0xff) | (value & 0xff),
            2 => (old & !0xffff) | (value & 0xffff),
            4 => value & 0xffff_ffff,
            _ => value,
        };
        self.regs.set(reg, v);
    }

    /// Read instruction bytes at `rip` out of our own address space.
    ///
    /// # Safety
    /// `rip` must be inside the arena or a currently-mapped shadow page; both
    /// are guaranteed here because the guest was executing there.
    unsafe fn peek_code(&self, rip: u64, out: &mut [u8]) -> usize {
        let n = self.arena.peek(rip, out);
        if n != 0 {
            return n;
        }
        match self.shadow.as_ref() {
            Some(sh) if sh.contains(rip) => {
                // Stop at the page boundary: the next page may not be mapped.
                // An instruction straddling the boundary will fail to decode
                // rather than read unmapped memory, which is the honest
                // outcome until the fetch path handles split pages.
                let avail = (0x1000 - (rip & 0xfff)) as usize;
                let n = out.len().min(avail);
                std::ptr::copy_nonoverlapping(rip as *const u8, out.as_mut_ptr(), n);
                n
            }
            _ => 0,
        }
    }

    /// Handle a trap taken while executing guest code.
    ///
    /// # Safety
    /// `uc` must be the live `ucontext` for the current signal.
    unsafe fn on_trap(&mut self, sig: c_int, info: *mut libc::siginfo_t, uc: *mut libc::ucontext_t) {
        let t0 = rdtsc();
        self.on_trap_inner(sig, info, uc);
        self.handler_cycles += rdtsc().wrapping_sub(t0);
        self.handler_traps += 1;
    }

    /// # Safety
    /// As [`on_trap`].
    unsafe fn on_trap_inner(
        &mut self,
        sig: c_int,
        info: *mut libc::siginfo_t,
        uc: *mut libc::ucontext_t,
    ) {
        if sig == KICK_SIGNAL {
            // Asynchronous, and signals are delivered between instructions, so
            // RIP is already at a boundary and the frame we build is coherent.
            // If the guest has interrupts masked the vector simply stays
            // pending and the guest resumes untouched.
            self.regs.load_from(&*uc);
            // The kick is also the *only* thing that moves the guest's clock
            // while it is running: a guest spinning on `jiffies` -- which is
            // exactly what calibrate_delay() does -- takes no exits at all, so
            // without this the timer would never fire and it would spin for
            // ever. Deriving the tick from real host time here keeps the PIT
            // and LAPIC timer honest regardless of how often we are kicked.
            self.advance_clock(now_ns());
            if self.try_deliver_interrupt() {
                self.regs.store_to(&mut *uc);
            }
            return;
        }

        if sig == libc::SIGTRAP {
            // `int3`. Linux uses it as a *mechanism*, not just for debuggers:
            // text_poke_bp() parks an int3 on an instruction it is patching so
            // other CPUs trap into an emulator while the rewrite lands, which
            // is how alternatives and static keys are applied. So this fires
            // during ordinary boot and has to be reflected, not treated as an
            // error.
            //
            // #BP is a trap: the CPU has already advanced RIP past the `int3`,
            // and that is exactly the value #BP pushes -- so unlike the
            // privileged-instruction path, RIP must not be rewound.
            self.regs.load_from(&*uc);
            if self.inject_exception(3, None).is_ok() {
                self.regs.store_to(&mut *uc);
            } else {
                let rip = self.regs.rip;
                self.exit_to_host(uc, Exit::Fault { rip, addr: rip });
            }
            return;
        }

        // A fault inside the entry trampoline is the guest stack not yet being
        // shadowed, taken *before* the guest register file has been installed.
        // The ucontext holds trampoline state, so capturing it into `self.regs`
        // would overwrite the guest's RIP with the address of the faulting
        // `pushq` -- after which `pushq`/`ret` would push and pop that same
        // address forever, a two-instruction loop that never faults again.
        // Service the page and leave both register files alone.
        let trap_rip = (*uc).uc_mcontext.gregs[libc::REG_RIP as usize] as u64;
        if in_entry_trampoline(trap_rip) {
            let addr = (*info).si_addr() as u64;
            // No injection from here: `self.regs` holds pre-entry guest state
            // and the trampoline is mid-flight, so there is nothing coherent to
            // vector into.
            match self.service_fault(uc, addr, false) {
                FaultOutcome::Filled => {}
                FaultOutcome::Exit(e) => self.exit_to_host(uc, e),
                FaultOutcome::Injected | FaultOutcome::Emulated | FaultOutcome::NotOurs => {
                    self.exit_to_host(uc, Exit::Fault { addr, rip: self.regs.rip })
                }
            }
            return;
        }

        self.regs.load_from(&*uc);

        if sig == libc::SIGSYS {
            // Syscall User Dispatch: RIP is already past the `syscall`, since the
            // instruction itself advances it (return address lands in RCX). This
            // is a trap, not a fault -- do not rewind or skip.
            let lstar = self.msrs.get(&MSR_LSTAR).copied().unwrap_or(0);
            if lstar == 0 {
                // No guest syscall entry point yet: there is nothing to reflect
                // into, so tell the VMM rather than inventing a destination.
                let nr = sigsys_syscall_nr(info) as u64;
                self.exit_to_host(uc, Exit::Syscall { nr });
                return;
            }
            // Exactly what `syscall` does in hardware.
            let star = self.msrs.get(&MSR_STAR).copied().unwrap_or(0);
            let fmask = self.msrs.get(&MSR_SFMASK).copied().unwrap_or(0);
            self.regs.rcx = self.regs.rip;
            self.regs.r11 = self.regs.rflags
                | if self.irq_enabled() { RFLAGS_IF } else { 0 };
            self.regs.rip = lstar;
            self.regs.rflags = (self.regs.rflags & !fmask) | 0x2;
            // IF is virtual, so SFMASK's IF bit has to be applied by hand.
            if fmask & RFLAGS_IF != 0 {
                self.set_irq_enabled(false);
            }
            // CS/SS come from STAR[47:32]; `syscall` does not switch stacks --
            // the guest kernel does that itself with swapgs.
            let sel = ((star >> 32) & 0xffff) as u16;
            self.sregs.cs = sel & !3;
            self.sregs.ss = (sel & !3).wrapping_add(8);
            self.set_cpl(0);
            self.regs.store_to(&mut *uc);
            return;
        }

        // A paging fault is distinguishable from the #GP a privileged
        // instruction raises: only the former carries SEGV_MAPERR/SEGV_ACCERR.
        // Checking this first means a demand-paging fill never has to decode
        // the faulting instruction at all.
        if sig == libc::SIGSEGV {
            // `libc` does not re-export these; they are the `si_code` values
            // from <asm-generic/siginfo.h>.
            const SEGV_MAPERR: c_int = 1;
            const SEGV_ACCERR: c_int = 2;
            // A protection-key violation reports its own si_code rather than
            // SEGV_ACCERR. Omitting it makes a PKU denial fall through to the
            // instruction decoder, which then reports a perfectly ordinary
            // `mov` as an unknown instruction.
            const SEGV_PKUERR: c_int = 4;
            let code = (*info).si_code;
            if code == SEGV_MAPERR || code == SEGV_ACCERR || code == SEGV_PKUERR {
                match self.service_fault(uc, (*info).si_addr() as u64, true) {
                    FaultOutcome::Filled => return,
                    FaultOutcome::Injected | FaultOutcome::Emulated => {
                        // Guest state changed -- either RIP is now at the
                        // guest's handler, or the device access retired.
                        self.regs.store_to(&mut *uc);
                        return;
                    }
                    FaultOutcome::Exit(e) => {
                        self.exit_to_host(uc, e);
                        return;
                    }
                    // A memory fault the shadow MMU declines means the guest
                    // reached *outside its own address space* -- at the VMM,
                    // which shares it. Report that, rather than falling through
                    // to the privileged-instruction decoder and calling a
                    // perfectly ordinary `mov` an unknown instruction.
                    //
                    // Privileged instructions do not arrive here: they raise
                    // #GP, whose si_code is SI_KERNEL rather than
                    // SEGV_MAPERR/SEGV_ACCERR.
                    FaultOutcome::NotOurs => {
                        let addr = (*info).si_addr() as u64;
                        self.exit_to_host(uc, Exit::Fault { addr, rip: self.regs.rip });
                        return;
                    }
                }
            }
        }

        // Fetch the faulting instruction. It lives in the arena, or in a
        // shadowed guest page -- either way it is mapped in our own address
        // space, so this is a plain read.
        let rip = self.regs.rip;
        let mut bytes = [0u8; 16];
        let n = self.peek_code(rip, &mut bytes);
        if n == 0 {
            self.exit_to_host(uc, Exit::Fault { addr: (*info).si_addr() as u64, rip });
            return;
        }

        let Some(d) = decode(&bytes[..n]) else {
            self.exit_to_host(uc, Exit::UnknownInstruction { rip, bytes });
            return;
        };

        self.emulated_insns += 1;
        if stats_enabled() {
            *self.insn_counts.entry(insn_name(&d.insn)).or_insert(0) += 1;
        }
        let next = rip + d.len as u64;

        match d.insn {
            Insn::Hlt => {
                // `hlt` is privileged: at CPL 3 it raises #GP, it does not stop
                // the machine. Exiting here instead parked the vCPU and stalled
                // the whole VM on a fault that the guest was perfectly able to
                // handle itself.
                if self.cpl() == 3 {
                    if debug_enabled() {
                        eprintln!("kvmu: HLT at CPL 3 rip={rip:#x} bytes={bytes:02x?}");
                    }
                    // #GP with a null selector error code, as for a privileged
                    // instruction executed in ring 3.
                    if self.inject_exception(13, Some(0)).is_ok() {
                        self.regs.store_to(&mut *uc);
                    } else {
                        self.exit_to_host(uc, Exit::UnknownInstruction { rip, bytes });
                    }
                    return;
                }
                self.regs.rip = next;
                self.exit_to_host(uc, Exit::Hlt);
            }
            Insn::Out { port, size } => {
                let port = self.resolve_port(port);
                let mask = io_mask(size);
                let value = (self.regs.rax & mask) as u32;
                // An in-kernel device retires the access without the VMM ever
                // seeing it, exactly as an in-kernel irqchip must.
                if self.legacy_io(port, Some(value as u8)).is_some() {
                    self.resume(uc, next);
                    return;
                }
                self.regs.rip = next;
                self.exit_to_host(uc, Exit::Io { dir: IoDir::Out, port, size, value });
            }
            Insn::In { port, size } => {
                let port = self.resolve_port(port);
                if let Some(v) = self.legacy_io(port, None) {
                    self.regs.rax = (self.regs.rax & !0xff) | v as u64;
                    self.resume(uc, next);
                    return;
                }
                self.regs.rip = next;
                self.pending_io_in = Some(PendingIoIn { size });
                self.exit_to_host(uc, Exit::Io { dir: IoDir::In, port, size, value: 0 });
            }

            // Everything below is handled entirely in software and the guest
            // resumes without the VMM ever being told.
            Insn::MovFromCr { cr, gpr } => {
                let v = self.read_cr(cr);
                self.regs.set(gpr, v);
                self.resume(uc, next);
            }
            Insn::MovToCr { cr, gpr } => {
                let v = self.regs.get(gpr);
                self.write_cr(cr, v);
                self.resume(uc, next);
            }
            Insn::MovFromDr { gpr, .. } => {
                self.regs.set(gpr, 0);
                self.resume(uc, next);
            }
            Insn::MovToDr { .. } => self.resume(uc, next),
            Insn::Rdmsr => {
                let idx = self.regs.rcx as u32;
                let v = match idx {
                    MSR_FS_BASE => self.sregs.fs_base,
                    MSR_GS_BASE => self.sregs.gs_base,
                    MSR_KERNEL_GS_BASE => self.sregs.kernel_gs_base,
                    MSR_EFER => self.sregs.efer,
                    _ => self.msrs.get(&idx).copied().unwrap_or(0),
                };
                self.regs.rax = v & 0xffff_ffff;
                self.regs.rdx = v >> 32;
                self.resume(uc, next);
            }
            Insn::Wrmsr => {
                let idx = self.regs.rcx as u32;
                let v = (self.regs.rdx << 32) | (self.regs.rax & 0xffff_ffff);
                match idx {
                    MSR_FS_BASE => self.sregs.fs_base = v,
                    MSR_GS_BASE => {
                        self.sregs.gs_base = v;
                        Self::set_host_gs_base(v);
                    }
                    MSR_KERNEL_GS_BASE => self.sregs.kernel_gs_base = v,
                    // EFER is mirrored into sregs so guest mode changes stay visible.
                    MSR_EFER => {
                        self.sregs.efer = v;
                        self.msrs.insert(idx, v);
                    }
                    // The guest hands over the physical address of its paravirt
                    // IF word. Seed it from what kvmu currently believes, so the
                    // two views start out identical whatever the guest left in
                    // its .bss, then let the guest own it from here.
                    MSR_KVMU_PV_IRQ => {
                        self.pv_irq_gpa = if v == 0 { None } else { Some(v & !7) };
                        let on = self.sregs.interrupts_enabled;
                        self.set_irq_enabled(on);
                        let waiting = !on && self.irq.highest().is_some();
                        self.set_irq_pending(waiting);
                        self.msrs.insert(idx, v);
                    }
                    _ => {
                        self.msrs.insert(idx, v);
                    }
                }
                self.resume(uc, next);
            }
            Insn::Cpuid => {
                let (f, i) = (self.regs.rax as u32, self.regs.rcx as u32);
                // kvmu's own leaf is answered by kvmu, never from the VMM's
                // table -- the guest must be able to detect the platform it is
                // actually executing on, not the one Firecracker described.
                let e = if f == KVMU_CPUID_LEAF {
                    CpuidEntry {
                        function: f,
                        index: i,
                        // EAX: feature bits. Bit 0 = the paravirt IF word,
                        // published through MSR_KVMU_PV_IRQ.
                        eax: 1,
                        ebx: KVMU_SIGNATURE,
                        ecx: KVMU_SIGNATURE,
                        edx: KVMU_SIGNATURE,
                    }
                } else {
                    self.lookup_cpuid(f, i)
                };
                if debug_enabled() {
                    eprintln!(
                        "kvmu: CPUID {f:#x}/{i} -> eax={:#x} ebx={:#x} ecx={:#x} edx={:#x}",
                        e.eax, e.ebx, e.ecx, e.edx
                    );
                }
                self.regs.rax = e.eax as u64;
                self.regs.rbx = e.ebx as u64;
                self.regs.rcx = e.ecx as u64;
                self.regs.rdx = e.edx as u64;
                self.resume(uc, next);
            }
            Insn::Ud2 => {
                // Vector 6, no error code. RIP stays on the `ud2` because that
                // is what the guest's handler expects to find in the bug table.
                if self.inject_exception(6, None).is_ok() {
                    self.regs.store_to(&mut *uc);
                } else {
                    self.exit_to_host(uc, Exit::UnknownInstruction { rip, bytes });
                }
            }
            Insn::Xgetbv => {
                let v = if self.regs.rcx as u32 == 0 { self.sregs.xcr0.max(1) } else { 0 };
                self.regs.rax = v & 0xffff_ffff;
                self.regs.rdx = v >> 32;
                self.resume(uc, next);
            }
            Insn::Xsetbv => {
                if self.regs.rcx as u32 == 0 {
                    // Bit 0 (x87) is architecturally always set.
                    self.sregs.xcr0 = ((self.regs.rdx << 32)
                        | (self.regs.rax & 0xffff_ffff))
                        | 1;
                }
                self.resume(uc, next);
            }
            // SMAP's escape hatch. The guest kernel brackets every deliberate
            // access to user memory with stac/clac; without them CR4.SMAP would
            // make copy_from_user() fault. Both #UD at CPL > 0, so they arrive
            // here rather than executing.
            Insn::Stac => {
                self.sregs.ac = true;
                self.resume(uc, next);
            }
            Insn::Clac => {
                self.sregs.ac = false;
                self.resume(uc, next);
            }
            // Returning to guest userspace. RIP and RFLAGS come back from the
            // registers `syscall` stashed them in.
            Insn::Sysret => {
                let star = self.msrs.get(&MSR_STAR).copied().unwrap_or(0);
                let sysret_cs = ((star >> 48) & 0xffff) as u16;
                self.regs.rip = self.regs.rcx;
                self.regs.rflags = (self.regs.r11 & RFLAGS_GUEST_SETTABLE) | 0x2;
                self.set_irq_enabled(self.regs.r11 & RFLAGS_IF != 0);
                self.sregs.cs = sysret_cs.wrapping_add(16) | 3;
                self.sregs.ss = sysret_cs.wrapping_add(8) | 3;
                self.set_cpl(3);
                self.regs.store_to(&mut *uc);
            }
            // Loading the task register. We only want the TSS base out of it:
            // RSP0 lives at offset 4 and is the stack an interrupt taken in
            // guest ring 3 switches to.
            Insn::LtrReg(r) => {
                let sel = self.regs.get(r) & 0xffff;
                let d = self.sregs.gdt_base + (sel & !0x7);
                if let (Ok(lo), Ok(hi)) = (self.read_linear(d, 8), self.read_linear(d + 8, 8)) {
                    self.sregs.tr_base = ((lo >> 16) & 0x00ff_ffff)
                        | (((lo >> 56) & 0xff) << 24)
                        | ((hi & 0xffff_ffff) << 32);
                    if debug_enabled() {
                        eprintln!(
                            "kvmu: LTR sel={sel:#x} gdt={:#x} desc={lo:#018x}/{hi:#018x} tr_base={:#x}",
                            self.sregs.gdt_base, self.sregs.tr_base
                        );
                    }
                } else if debug_enabled() {
                    eprintln!("kvmu: LTR sel={sel:#x} gdt={:#x} DESCRIPTOR UNREADABLE", self.sregs.gdt_base);
                }
                self.sregs.tr = sel as u16;
                self.resume(uc, next);
            }
            Insn::Cli => {
                self.set_irq_enabled(false);
                self.resume(uc, next);
            }
            Insn::Sti => {
                self.set_irq_enabled(true);
                // Anything that arrived while interrupts were masked becomes
                // deliverable now. RIP must advance past the `sti` first, so the
                // handler returns to the instruction after it.
                //
                // Real x86 also blocks interrupts for exactly one instruction
                // after `sti`, so that `sti; hlt` cannot race; we deliver
                // immediately instead, which is a (documented) deviation.
                self.regs.rip = next;
                self.try_deliver_interrupt();
                self.regs.store_to(&mut *uc);
            }
            // Descriptor-table and cache maintenance: accepted and ignored. The
            // guest's GDT/IDT are not consulted while it runs under host paging.
            Insn::MovToSeg { sreg, gpr } => {
                let sel = self.regs.get(gpr) as u16;
                // In 64-bit mode DS/ES/SS/CS have no base -- the CPU treats it
                // as zero whatever the descriptor says -- so recording the
                // selector is the whole of the semantics. FS and GS do have
                // bases, but a selector load takes them from the descriptor,
                // and Linux loads a flat one here before setting the real base
                // through MSR_{FS,GS}_BASE.
                match sreg {
                    0 => self.sregs.es = sel,
                    1 => self.sregs.cs = sel,
                    2 => self.sregs.ss = sel,
                    3 => self.sregs.ds = sel,
                    4 => {
                        self.sregs.fs = sel;
                        self.sregs.fs_base = 0;
                    }
                    _ => {
                        self.sregs.gs = sel;
                        self.sregs.gs_base = 0;
                        Self::set_host_gs_base(0);
                    }
                }
                self.resume(uc, next);
            }
            Insn::MovFromSeg { sreg, gpr } => {
                let sel = match sreg {
                    0 => self.sregs.es,
                    1 => self.sregs.cs,
                    2 => self.sregs.ss,
                    3 => self.sregs.ds,
                    4 => self.sregs.fs,
                    _ => self.sregs.gs,
                };
                self.regs.set(gpr, sel as u64);
                self.resume(uc, next);
            }
            Insn::Swapgs => {
                // Exchange the two halves and make the new one take effect
                // immediately: we are about to sigreturn straight back into
                // guest code that expects %gs to have changed.
                std::mem::swap(&mut self.sregs.gs_base, &mut self.sregs.kernel_gs_base);
                Self::set_host_gs_base(self.sregs.gs_base);
                self.sregs.user_gs = !self.sregs.user_gs;
                // `swapgs` alone is *not* a reliable CPL signal -- one unpaired
                // swapgs inverts the sense for good, which was tried and
                // reverted. It is reliable as the *timing* half of the answer,
                // with the guest's published ring as the authoritative half.
                self.resume(uc, next);
            }
            // Loading a descriptor-table register. The guest's IDT in
            // particular must be recorded: Linux builds its early page tables
            // *from its own #PF handler*, so without this the first direct-map
            // access is unrecoverable.
            Insn::Lidt(m) | Insn::Lgdt(m) => {
                let ea = self.effective_address(&m, next);
                match (self.read_linear(ea, 2), self.read_linear(ea + 2, 8)) {
                    (Ok(limit), Ok(base)) => {
                        if matches!(d.insn, Insn::Lidt(_)) {
                            self.sregs.idt_base = base;
                            self.sregs.idt_limit = limit as u16;
                        } else {
                            self.sregs.gdt_base = base;
                            self.sregs.gdt_limit = limit as u16;
                        }
                        self.resume(uc, next);
                    }
                    // The descriptor itself is unreadable; the guest is about to
                    // be very confused either way, so say so.
                    _ => self.exit_to_host(uc, Exit::Fault { addr: ea, rip }),
                }
            }
            Insn::Sgdt | Insn::Sidt | Insn::Ltr | Insn::Lldt
            | Insn::Str | Insn::Sldt | Insn::Wbinvd | Insn::Invd
            | Insn::Lmsw | Insn::Smsw => self.resume(uc, next),

            // Dropping one page from the shadow. This was previously a no-op,
            // which is silent and destructive: the guest changes a PTE, flushes
            // the TLB expecting the new translation to take effect, and instead
            // keeps writing through the *old* host mapping. Linux's
            // __text_poke() does exactly that -- it repoints one scratch page at
            // each frame it patches in turn -- so every poke after the first
            // landed on the frame the previous one had used.
            Insn::Invlpg(m) => {
                let ea = self.effective_address(&m, next);
                if let Some(s) = self.shadow.as_ref() {
                    s.invlpg(ea);
                }
                self.resume(uc, next);
            }

            Insn::Rdtsc | Insn::Rdtscp => {
                // These execute natively; reaching here means the CPU trapped for
                // another reason, so treat it as a genuine fault.
                self.exit_to_host(uc, Exit::Fault { addr: (*info).si_addr() as u64, rip });
            }
            Insn::Iret => match self.emulate_iret() {
                // emulate_iret sets RIP/RSP/RFLAGS itself; do not advance past
                // the instruction, we are returning somewhere else entirely.
                Ok(()) => {
                    // `iret` restores IF, so a vector that was held off while
                    // the handler ran becomes deliverable at this boundary --
                    // which is exactly what hardware does. Without this, a
                    // second pending interrupt would wait until the next
                    // unrelated exit.
                    self.try_deliver_interrupt();
                    self.regs.store_to(&mut *uc)
                }
                Err(_) => self.exit_to_host(uc, Exit::Shutdown),
            },
            Insn::Lret { size } => match self.emulate_lret(size) {
                // Like `iret`, this lands somewhere else entirely, so RIP must
                // not be advanced past the instruction.
                Ok(()) => self.regs.store_to(&mut *uc),
                Err(_) => self.exit_to_host(uc, Exit::Shutdown),
            },
            Insn::NotPrivileged => {
                self.exit_to_host(uc, Exit::UnknownInstruction { rip, bytes });
            }
        }
    }

    /// Resume the guest at `next`, applying our register updates to the context.
    ///
    /// # Safety
    /// `uc` must be the live `ucontext` for the current signal.
    unsafe fn resume(&mut self, uc: *mut libc::ucontext_t, next: u64) {
        self.regs.rip = next;
        self.regs.store_to(&mut *uc);
    }

    /// Arm syscall interception iff guest *userspace* is about to run.
    ///
    /// This gate is only trustworthy because `cpl` is derived from `swapgs`
    /// (see `Insn::Swapgs`). It cannot be derived from the return to userspace
    /// itself: the guest gets there with an `iretq` whose target CS has RPL 3,
    /// and **that does not fault** -- host CPL is already 3, so it is a
    /// same-privilege return and executes natively. The same shape of problem as
    /// `pushfq`: an instruction we assumed we would intercept is legal at CPL 3.
    ///
    /// Blocking unconditionally would be simpler and is tempting, since the
    /// guest kernel never executes `syscall`. It is not currently safe: host
    /// code still runs on this thread between the handler and the guest, and
    /// trapping *its* syscalls kills the process outright.
    fn arm_sud(&self) {
        sud_set(if self.cpl() == 3 { SUD_BLOCK } else { SUD_ALLOW });
    }

    fn resolve_port(&self, p: Port) -> u16 {
        match p {
            Port::Imm(i) => i as u16,
            Port::Dx => self.regs.rdx as u16,
        }
    }

    fn read_cr(&self, cr: u8) -> u64 {
        match cr {
            0 => self.sregs.cr0,
            2 => self.sregs.cr2,
            3 => self.sregs.cr3,
            4 => self.sregs.cr4,
            8 => self.sregs.cr8,
            _ => 0,
        }
    }

    fn write_cr(&mut self, cr: u8, v: u64) {
        // Only the bits that change how a translation *resolves* may flush the
        // shadow. CR0.TS is rewritten on every FPU context switch and CR4 gets
        // touched for non-paging reasons too; flushing on those would rebuild
        // the whole window thousands of times a second, which is slow enough to
        // break the guest's own timing loops (it showed up as
        // "tsc: Unable to calibrate against PIT").
        const CR0_PAGING: u64 = (1 << 16) | (1 << 31); // WP, PG
        const CR4_PAGING: u64 = (1 << 4)   // PSE
            | (1 << 5)                     // PAE
            | (1 << 7)                     // PGE
            | (1 << 12)                    // LA57
            | (1 << 17)                    // PCIDE
            | (1 << 20)                    // SMEP
            | (1 << 21); // SMAP

        let flush = match cr {
            0 => (self.sregs.cr0 ^ v) & CR0_PAGING != 0,
            // Writing CR3 *is* how software asks for a flush, so it counts even
            // when the value is unchanged.
            3 => true,
            4 => (self.sregs.cr4 ^ v) & CR4_PAGING != 0,
            _ => false,
        };

        match cr {
            0 => self.sregs.cr0 = v,
            2 => self.sregs.cr2 = v,
            3 => self.sregs.cr3 = v,
            4 => self.sregs.cr4 = v,
            8 => self.sregs.cr8 = v,
            _ => {}
        }

        if let Some(sh) = self.shadow.as_ref() {
            match (flush, cr) {
                // A CR3 write switches address space, so only the *user*
                // mappings become wrong. Kernel text, the direct map, vmalloc
                // and vmemmap are identical in every address space -- Linux
                // marks them global precisely so hardware does not flush them
                // here either. Dropping the whole window instead cost ~200k
                // redundant faults per boot, which measured as most of the gap
                // to real KVM.
                (true, 3) => sh.flush_user(),
                // CR0.WP / CR4.SMEP / SMAP change what *every* existing mapping
                // is allowed to do, so those really do need the lot.
                (true, _) => sh.flush_all(),
                _ => {}
            }
        }
    }

    fn lookup_cpuid(&self, f: u32, i: u32) -> CpuidEntry {
        let zero = CpuidEntry { function: f, index: i, eax: 0, ebx: 0, ecx: 0, edx: 0 };
        if let Some(e) = self.cpuid.iter().find(|e| e.function == f && e.index == i) {
            return *e;
        }
        // A *subleaf-indexed* leaf must report zeros for a subleaf we do not
        // describe, because that is how the guest is told to stop walking.
        // Falling back to the leaf's first entry here is not a harmless
        // approximation -- it is an infinite loop. Linux's
        // detect_extended_topology() walks leaf 0xB until a subleaf reports
        // level type 0, and answering every subleaf with subleaf 0's
        // `ecx=0x100` (type 1) hung the boot at subleaf ~4,000,000.
        if SUBLEAF_INDEXED_CPUID.contains(&f) {
            return zero;
        }
        // Everything else ignores ECX, exactly as hardware does.
        self.cpuid.iter().find(|e| e.function == f).copied().unwrap_or(zero)
    }
}

// Open the protection key, then fall into [`exit_trampoline`].
//
// A separate entry point rather than a branch inside `exit_trampoline`, because
// the branch would itself have to read VMM memory to know which way to go.
// `wrpkru` clobbers only eax/ecx/edx, so the `vcpu` argument in RDI survives.
core::arch::global_asm!(
    ".globl kvmu_exit_trampoline_pku",
    ".hidden kvmu_exit_trampoline_pku",
    "kvmu_exit_trampoline_pku:",
    "xorl %eax, %eax",
    "xorl %ecx, %ecx",
    "xorl %edx, %edx",
    "wrpkru",
    "jmp {rust}",
    rust = sym exit_trampoline,
    options(att_syntax)
);

extern "C" {
    /// Assembly shim that re-opens the PKU key before [`exit_trampoline`].
    fn kvmu_exit_trampoline_pku();
}

/// Resumes host execution after a VM exit.
///
/// `sigreturn` drops us here on the host stack, out of signal context, so the
/// `setcontext` below runs as a normal call and pairs correctly with the
/// `getcontext` in [`Vcpu::run`].
extern "C" fn exit_trampoline(vcpu: *mut Vcpu) -> ! {
    // SAFETY: `vcpu` was planted in RDI by `exit_to_host` and points at the
    // boxed Vcpu whose `run()` frame `host_ctx` describes.
    unsafe {
        setcontext(&(*vcpu).host_ctx);
    }
    unreachable!("setcontext returned in exit trampoline");
}

/// Extract `si_syscall` from a `SIGSYS` `siginfo_t`.
///
/// The libc crate exposes no accessor for the `_sigsys` arm of the `_sifields`
/// union, so we read it by offset. On 64-bit Linux the common header is
/// `si_signo`, `si_errno`, `si_code` (3 x 4 bytes) padded to 16, after which
/// `_sigsys` lays out `_call_addr` (8 bytes) then `_syscall` (4 bytes) --
/// putting the syscall number at offset 24.
///
/// # Safety
/// `info` must be a `siginfo_t` delivered for `SIGSYS`.
unsafe fn sigsys_syscall_nr(info: *const libc::siginfo_t) -> i32 {
    const SI_SYSCALL_OFFSET: usize = 24;
    (info as *const u8).add(SI_SYSCALL_OFFSET).cast::<i32>().read_unaligned()
}

#[inline]
fn io_mask(size: u8) -> u64 {
    match size {
        1 => 0xff,
        2 => 0xffff,
        _ => 0xffff_ffff,
    }
}

/// A deliberately modest CPUID view. Advertising less than the host is safe;
/// advertising more is not, so we expose a conservative baseline.
/// The synthetic CPU the guest sees.
///
/// Nothing here is read from the host: intercepting `cpuid` so the guest cannot
/// observe the real machine is one of the four interception mechanisms the
/// design rests on. Every feature bit set below is one kvmu can actually back.
///
/// The leaf *set* is not arbitrary either. Firecracker's CPUID normalisation
/// refuses to boot without leaves 0, 1, 6, 7, 0xA, and 0x80000000-1, -5, -6, -8;
/// a missing one aborts with `MissingLeaf...` before the guest ever runs.
pub fn default_cpuid() -> Vec<CpuidEntry> {
    let e = |function: u32, index: u32, eax: u32, ebx: u32, ecx: u32, edx: u32| CpuidEntry {
        function,
        index,
        eax,
        ebx,
        ecx,
        edx,
    };
    // "GenuineIntel" -- Firecracker rejects any other vendor outright.
    let (v_ebx, v_edx, v_ecx) = (
        u32::from_le_bytes(*b"Genu"),
        u32::from_le_bytes(*b"ineI"),
        u32::from_le_bytes(*b"ntel"),
    );
    let brand = b"kvmu direct-execution vCPU      ";
    let w = |b: &[u8], i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);

    vec![
        // Leaf 0: highest standard leaf, and the vendor string.
        e(0x0, 0, 0x16, v_ebx, v_ecx, v_edx),
        // Leaf 1: family/model/stepping and the base feature set.
        //   EDX: FPU, VME, DE, PSE, TSC, MSR, PAE, MCE, CX8, APIC, SEP, MTRR,
        //        PGE, MCA, CMOV, PAT, PSE36, CLFSH, MMX, FXSR, SSE, SSE2
        //   ECX: SSE3, PCLMULQDQ, SSSE3, CX16, SSE4.1, SSE4.2, POPCNT, HYPERVISOR
        // XSAVE and OSXSAVE are deliberately absent: advertising them makes the
        // guest execute `xsetbv` and manage extended state kvmu does not save
        // across a trap. Legacy FXSAVE covers everything a guest kernel needs.
        // Deliberately absent: VMX (we cannot nest), AVX and beyond (the guest
        // would use state we do not save), x2APIC (no IPI support yet).
        e(
            0x1,
            0,
            0x0003_06a9,
            // EBX: CLFLUSH line size 8*8=64B, one logical processor, APIC id 0.
            0x0000_0800,
            (1 << 0) | (1 << 1) | (1 << 9) | (1 << 13) | (1 << 19) | (1 << 20)
                | (1 << 23) | (1 << 31),
            (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5)
                | (1 << 6) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 11)
                | (1 << 12) | (1 << 13) | (1 << 14) | (1 << 15) | (1 << 16)
                | (1 << 17) | (1 << 19) | (1 << 23) | (1 << 24) | (1 << 25)
                | (1 << 26),
        ),
        // Leaf 4: deterministic cache parameters. Subleaf 3 terminates the list
        // by reporting cache type 0.
        e(0x4, 0, 0x0000_0121, 0x0140_01c0, 0x0000_003f, 0x0000_0001),
        e(0x4, 1, 0x0000_0122, 0x01c0_003f, 0x0000_003f, 0x0000_0001),
        e(0x4, 2, 0x0000_0143, 0x03c0_003f, 0x0000_01ff, 0x0000_0001),
        e(0x4, 3, 0x0000_0000, 0, 0, 0),
        // Leaf 6: thermal and power management. Nothing offered.
        e(0x6, 0, 0, 0, 0, 0),
        // Leaf 7 subleaf 0: SMEP (7) and SMAP (20), because the shadow MMU
        // enforces both.
        //
        // FSGSBASE (bit 0) *is* advertised, and the guest declines it itself.
        //
        // kvmu cannot let the guest use `wrfsbase`/`wrgsbase`: both are
        // unprivileged, so they change the real bases without trapping, kvmu's
        // tracked copies go stale, and `wrgsbase` additionally displaces the
        // `swapgs` that `Vcpu::cpl` reads as its timing signal.
        //
        // Hiding the bit here was the previous answer and it only works where
        // `cpuid` can be intercepted -- CPUID faulting is **Intel-only**, so on
        // AMD the guest sees the host's bit no matter what this table says. The
        // guest therefore calls `setup_clear_cpu_cap(X86_FEATURE_FSGSBASE)` in
        // `kvmu_pv_irq_init()` (see kernel/pvirq.py), which is vendor-neutral
        // and needs nothing from us. Advertising it here keeps this table
        // honest about the CPU and proves that path is the one doing the work.
        //
        // SMAP (bit 20) is deliberately **not** advertised, and that is a
        // performance decision with a measured basis. `stac`/`clac` are
        // privileged, so each one is a full signal round trip to flip one
        // virtual RFLAGS bit -- and Linux brackets every `copy_{to,from}_user`
        // with a pair. `KVMU_STATS=1` counted **19,057** of them in one boot,
        // 12% of all traps, third behind only the two console I/O opcodes.
        //
        // Nothing needs to be emulated away to remove them: Linux emits `stac`
        // through `alternative("", __ASM_STAC, X86_FEATURE_SMAP)`, so a guest
        // that sees no SMAP has them patched to NOPs before it leaves
        // `check_bugs()`. Stock kernel machinery, no guest patch, no decoder
        // work.
        //
        // What the guest gives up is real and worth stating: SMAP is a
        // hardening feature, and without it a guest-kernel bug that touches
        // user memory outside `copy_*_user` faults on hardware but not here.
        // It costs nothing kvmu was providing, though -- `Shadow` enforces SMAP
        // only when the guest sets `CR4.SMAP`, which it now never will, so the
        // walker and the guest agree. kvmu is a bring-up tool, not a sandbox
        // (see the isolation section above); this changes no boundary that was
        // being relied on.
        e(0x7, 0, 0, (1 << 0) | (1 << 7), 0, 0),
        // Leaf 0xA: performance monitoring. Version 0 == none available.
        e(0xa, 0, 0, 0, 0, 0),
        // Leaf 0xB: extended topology. One thread per core, one core, so the
        // guest concludes a uniprocessor machine.
        e(0xb, 0, 0x0000_0000, 0x0000_0001, 0x0000_0100, 0x0000_0000),
        e(0xb, 1, 0x0000_0000, 0x0000_0001, 0x0000_0201, 0x0000_0000),
        // Subleaf 2 terminates the topology walk: ECX[15:8] (level type) is 0,
        // ECX[7:0] echoes the subleaf number, as hardware does.
        e(0xb, 2, 0x0000_0000, 0x0000_0000, 0x0000_0002, 0x0000_0000),
        // Leaf 0x15: TSC / core-crystal ratio. This is how a guest with no
        // legacy PIC learns its TSC frequency -- Firecracker's MADT declares no
        // 8259, so `pit_calibrate_tsc()` returns immediately without measuring
        // and the guest would otherwise mark its TSC unstable and have no
        // timebase at all. Ratio 1:1 with the crystal reported as the measured
        // host frequency, because guest `rdtsc` *is* host `rdtsc`.
        e(0x15, 0, 1, 1, host_tsc_hz() as u32, 0),
        // Leaf 0x16: nominal base frequency in MHz, the coarser fallback.
        e(0x16, 0, (host_tsc_hz() / 1_000_000) as u32, (host_tsc_hz() / 1_000_000) as u32, 0, 0),
        // Leaf 0x80000000: highest extended leaf.
        e(0x8000_0000, 0, 0x8000_0008, 0, 0, 0),
        // Leaf 0x80000001: SYSCALL (11), NX (20) and long mode (29). NX matters
        // -- the guest kernel sets EFER.NXE and the shadow MMU honours it.
        e(0x8000_0001, 0, 0, 0, 1 << 0, (1 << 11) | (1 << 20) | (1 << 29)),
        // Leaves 0x80000002-4: the processor brand string.
        e(0x8000_0002, 0, w(brand, 0), w(brand, 4), w(brand, 8), w(brand, 12)),
        e(0x8000_0003, 0, w(brand, 16), w(brand, 20), w(brand, 24), w(brand, 28)),
        e(0x8000_0004, 0, 0x0000_0020, 0x0000_0020, 0x0000_0020, 0x0000_0000),
        // Leaf 0x80000005: L1 cache. Intel reports zero here, but the leaf must
        // exist or Firecracker aborts with MissingLeaf0x80000005.
        e(0x8000_0005, 0, 0, 0, 0, 0),
        // Leaf 0x80000006: L2 cache, 512KB 16-way with 64-byte lines.
        e(0x8000_0006, 0, 0, 0, 0x0200_4040, 0),
        // Leaf 0x80000007: invariant TSC (EDX bit 8). True here because guest
        // rdtsc executes natively against the host's own invariant TSC.
        e(0x8000_0007, 0, 0, 0, 0, 1 << 8),
        // Leaf 0x80000008: 40 physical and 48 linear address bits. The 48 is
        // load-bearing -- it is what tells the guest it has 4-level paging,
        // which is the layout the shadow MMU walks.
        e(0x8000_0008, 0, 0x0000_3028, 0, 0, 0),
    ]
}

/// Signal entry point for every guest trap.
///
/// # Safety
/// Installed via `sigaction`; the kernel guarantees the argument shapes.
extern "C" fn on_signal(sig: c_int, info: *mut libc::siginfo_t, ucp: *mut c_void) {
    // First, before anything that could make a syscall. Under SUD the selector
    // is still BLOCK on entry, so any libc call from here -- including the ones
    // inside the shadow-fill path -- would recurse straight back into SIGSYS.
    sud_set(SUD_ALLOW);
    let uc = ucp as *mut libc::ucontext_t;

    // A trap taken while another is being serviced. The shadow-fill path is
    // designed to survive this, so it is not automatically a bug -- but it is
    // where the boot currently dies, so say exactly what arrived.
    if IN_HANDLER.swap(true, std::sync::atomic::Ordering::Relaxed) {
        // SAFETY: reading the context and siginfo the kernel just handed us.
        unsafe {
            raw_trace(
                b"NESTED",
                &[
                    (b"sig", sig as u64),
                    (b"rip", (*uc).uc_mcontext.gregs[libc::REG_RIP as usize] as u64),
                    (b"addr", (*info).si_addr() as u64),
                    (b"err", (*uc).uc_mcontext.gregs[libc::REG_ERR as usize] as u64),
                    (b"code", (*info).si_code as u64),
                ],
            );
        }
    }

    if sig == libc::SIGBUS {
        // Unconditional and allocation-free: this is the signal the boot dies
        // on, and it has to be reported before anything else can go wrong.
        // SAFETY: reading the context and siginfo the kernel just handed us.
        unsafe {
            raw_trace(
                b"SIGBUS",
                &[
                    (b"rip", (*uc).uc_mcontext.gregs[libc::REG_RIP as usize] as u64),
                    (b"addr", (*info).si_addr() as u64),
                    (b"err", (*uc).uc_mcontext.gregs[libc::REG_ERR as usize] as u64),
                    (b"code", (*info).si_code as u64),
                ],
            );
        }
    }
    let vcpu = CURRENT.with(|c| c.get());

    // A trap with no vCPU running, or from code that is neither the guest nor
    // our entry sequence, is a fault in our own process. Swallowing it would
    // turn a host bug into silent corruption, so restore the default action and
    // let it kill us.
    // The kick is asynchronous and may land while the vCPU thread is in host
    // code, where there is no guest to interrupt. Ignoring it is correct: the
    // interrupt is already pending and will be delivered at the next entry.
    if sig == KICK_SIGNAL {
        // Ignore unless the trapped context really is guest code. `CURRENT` is
        // set for the whole of `run()`, which includes the entry and exit
        // trampolines and every host-side emulation step, and in those the
        // ucontext holds *our* registers, not the guest's -- capturing them
        // into the register file corrupts it (see the gotcha in §9; it showed
        // up here as the guest dying on SIGILL a few lines into boot).
        //
        // Dropping the kick costs nothing: the vector is already pending on the
        // IrqLine and gets delivered at the next entry, which is one of the
        // four architectural delivery points.
        if vcpu.is_null() {
            IN_HANDLER.store(false, std::sync::atomic::Ordering::Relaxed);
            return;
        }
        // SAFETY: CURRENT is non-null only while `run()` owns this vCPU.
        let v = unsafe { &*vcpu };
        // SAFETY: the kernel supplied a valid ucontext.
        let rip = unsafe { (*uc).uc_mcontext.gregs[libc::REG_RIP as usize] as u64 };
        let in_guest_code =
            v.arena.contains(rip) || v.shadow.as_ref().is_some_and(|s| s.contains(rip));
        if !in_guest_code {
            IN_HANDLER.store(false, std::sync::atomic::Ordering::Relaxed);
            return;
        }
    }

    let in_guest = if vcpu.is_null() {
        false
    } else {
        // SAFETY: CURRENT is non-null only while `run()` owns this vCPU.
        let v = unsafe { &*vcpu };
        // SAFETY: the kernel supplied a valid ucontext and siginfo.
        let rip = unsafe { (*uc).uc_mcontext.gregs[libc::REG_RIP as usize] as u64 };
        let addr = unsafe { (*info).si_addr() as u64 };
        let in_shadow = |a: u64| v.shadow.as_ref().is_some_and(|s| s.contains(a));

        sig == libc::SIGSYS
            || sig == KICK_SIGNAL
            // Unpaged: guest code lives in the arena.
            || v.arena.contains(rip)
            // Paged: guest code lives at a guest VA inside the shadow window.
            || in_shadow(rip)
            // Faulting on the guest stack while entering the guest. Require the
            // *address* to be a guest address, so a genuine bug in the entry
            // sequence still crashes us rather than being absorbed.
            || (in_entry_trampoline(rip) && in_shadow(addr))
    };

    if !in_guest && debug_enabled() {
        // SAFETY: reading the trapped context for diagnostics only.
        unsafe {
            // `code` and `rsp` are what distinguish the failure modes here and
            // are worth the two extra fields: si_code separates a protection-key
            // denial (SEGV_PKUERR=4) from a #GP (SI_KERNEL=128, si_addr=0), which
            // look identical otherwise, and a trampoline fault is almost always
            // about where RSP points.
            eprintln!(
                "kvmu: DECLINED sig={} code={} rip={:#x} addr={:#x} rsp={:#x} err={:#x} vcpu_null={}",
                sig,
                (*info).si_code,
                (*uc).uc_mcontext.gregs[libc::REG_RIP as usize] as u64,
                (*info).si_addr() as u64,
                (*uc).uc_mcontext.gregs[libc::REG_RSP as usize] as u64,
                (*uc).uc_mcontext.gregs[libc::REG_ERR as usize] as u64,
                vcpu.is_null(),
            );
        }
    }
    if !in_guest {
        // SAFETY: resetting to SIG_DFL and re-raising produces the normal crash.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = libc::SIG_DFL;
            libc::sigaction(sig, &sa, std::ptr::null_mut());
            raw_trace(
                b"DECLINED",
                &[
                    (b"sig", sig as u64),
                    (b"rip", (*uc).uc_mcontext.gregs[libc::REG_RIP as usize] as u64),
                    (b"addr", (*info).si_addr() as u64),
                ],
            );
        }
        IN_HANDLER.store(false, std::sync::atomic::Ordering::Relaxed);
        return;
    }

    // SAFETY: `vcpu` is non-null and points at the boxed Vcpu owned by `run()`
    // on this thread, which is blocked in the guest and cannot be aliased.
    unsafe { (*vcpu).on_trap(sig, info, uc) };

    // Re-arm syscall interception at the *single* point where control goes back
    // to the guest, and only then. Doing it inside `resume()` was too early:
    // the handler still runs host code afterwards -- debug output, exit
    // bookkeeping -- and those are syscalls, which promptly trapped as SIGSYS.
    // A pending exit means we are returning to the VMM instead, which needs the
    // selector left open.
    // SAFETY: same aliasing argument as the call above.
    IN_HANDLER.store(false, std::sync::atomic::Ordering::Relaxed);
    // SAFETY: same aliasing argument as the `on_trap` call above.
    if unsafe { (*vcpu).pending_exit.is_none() } {
        // SAFETY: same aliasing argument as the `on_trap` call above.
        unsafe { (*vcpu).arm_sud() };
        // Ask the trampoline to restore the guest's FS base on its way out. It
        // must not happen here -- see PENDING_GUEST_FS.
        PENDING_GUEST_FS.store(
            unsafe { (*vcpu).sregs.fs_base },
            std::sync::atomic::Ordering::Relaxed,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reg_roundtrip_through_ucontext() {
        // SAFETY: zeroed ucontext used purely as a register carrier here.
        let mut uc: libc::ucontext_t = unsafe { std::mem::zeroed() };
        let r = Regs {
            rax: 1, rbx: 2, rcx: 3, rdx: 4, rsi: 5, rdi: 6, rbp: 7, rsp: 8,
            r8: 9, r9: 10, r10: 11, r11: 12, r12: 13, r13: 14, r14: 15, r15: 16,
            rip: 0x1234, rflags: 0x202,
        };
        r.store_to(&mut uc);
        let mut back = Regs::default();
        back.load_from(&uc);
        assert_eq!(r, back);
    }

    #[test]
    fn gpr_index_mapping_matches_encoding() {
        let mut r = Regs::default();
        // Encoding order is rax,rcx,rdx,rbx,rsp,rbp,rsi,rdi -- note rcx before rdx.
        for i in 0..16u8 {
            r.set(i, 0x100 + i as u64);
        }
        assert_eq!(r.rax, 0x100);
        assert_eq!(r.rcx, 0x101);
        assert_eq!(r.rdx, 0x102);
        assert_eq!(r.rbx, 0x103);
        assert_eq!(r.r15, 0x10f);
        for i in 0..16u8 {
            assert_eq!(r.get(i), 0x100 + i as u64);
        }
    }

    #[test]
    fn io_in_completion_respects_width() {
        let arena = Arena::new(0x1_0000_0000, 0x1000).unwrap();
        let mut v = Vcpu::new(arena);
        v.regs.rax = 0xffff_ffff_ffff_ffff;
        v.pending_io_in = Some(PendingIoIn { size: 1 });
        v.complete_io_in(0x42);
        // A byte-wide `in` replaces only AL.
        assert_eq!(v.regs.rax, 0xffff_ffff_ffff_ff42);

        v.regs.rax = 0xffff_ffff_ffff_ffff;
        v.pending_io_in = Some(PendingIoIn { size: 4 });
        v.complete_io_in(0xdead_beef);
        // A 32-bit `in` zero-extends into the full register.
        assert_eq!(v.regs.rax, 0xdead_beef);
    }

    #[test]
    fn arena_rejects_out_of_range_peek() {
        let arena = Arena::new(0x2_0000_0000, 0x1000).unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(arena.peek(0x1_0000_0000, &mut buf), 0);
        assert_eq!(arena.peek(0x2_0000_0000, &mut buf), 16);
        // A read near the end is clamped rather than running off the mapping.
        assert_eq!(arena.peek(0x2_0000_0ff8, &mut buf), 8);
    }
}
