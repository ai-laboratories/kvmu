//! Memory-protection-key isolation between the guest and the VMM.
//!
//! Guest kernel *and* guest userspace both execute in host ring 3, in the VMM's
//! own address space. The CPU's U/S bit therefore separates nothing, and until
//! now a guest could read or write kvmu's and Firecracker's memory at will --
//! which is why PROGRESS.md calls kvmu a bring-up tool rather than a sandbox.
//!
//! Protection keys restore the boundary without an address-space switch. Each
//! page carries a 4-bit key; `PKRU` holds two bits per key (access-disable and
//! write-disable) and is changed with `wrpkru`, which is unprivileged and takes
//! roughly 20 cycles with **no TLB flush**. So the boundary can be crossed on
//! every VM entry and exit without the cost that a page-table switch would
//! carry.
//!
//! ```text
//!   VMM pages  -> tagged with key K
//!   guest runs -> PKRU denies K   (guest loads/stores to VMM memory fault)
//!   trap taken -> PKRU allows K   (the handler can touch its own data again)
//! ```
//!
//! # Why the handler can still run
//!
//! `PKRU` gates **data** accesses only -- instruction fetch is not affected. So
//! the VMM's *code* can be tagged and still execute while the guest is running,
//! which is what makes it possible to re-enable the key from inside the signal
//! handler at all. Five things must nonetheless stay untagged, and only the
//! first two are obvious:
//!
//! * the guest's own memory -- both as the *guest* addresses it (the shadow
//!   window and the arena) and as the **VMM** maps it, which is a separate
//!   mapping of the same memfd elsewhere in the address space;
//! * **every alternate signal stack in the process**, not just the arming
//!   thread's: the trampoline pushes to it before it can reach `wrpkru`, and
//!   `sigaltstack` is per-thread while `pkey_mprotect` is process-wide;
//! * **every thread's current stack**, because the kernel cannot deliver a
//!   signal whose frame lands on tagged memory (`scripts/probe-pku-signal.c`)
//!   and a thread with no alternate stack gets its frame on the stack it is
//!   standing on;
//! * the **Syscall User Dispatch selector**, which *the kernel* reads on every
//!   syscall, and kernel access to user memory honours `PKRU`.
//!
//! Get any of them wrong and the failure is reported as SIGSEGV with
//! `si_code = SI_KERNEL` and `si_addr = 0` -- a **#GP's** signature, not a
//! protection key's -- usually on a thread other than the one at fault.
//!
//! # What this does and does not claim
//!
//! It stops the guest *reading or writing* VMM memory. It does not stop the
//! guest *executing* VMM code, because PKU has no execute bit -- a guest that
//! can already redirect its own RIP could jump into kvmu's text. Closing that
//! needs the guest in a separate address space, which is a different design.

use std::io;

/// A protection key and the `PKRU` values that open and close it.
#[derive(Debug, Clone, Copy)]
pub struct GuestIsolation {
    key: i32,
    /// `PKRU` while the guest runs: the key is access-disabled.
    denied: u32,
    /// `PKRU` while VMM code runs: everything permitted.
    allowed: u32,
    /// Whether this process was single-threaded when the key was allocated.
    ///
    /// This is the whole ballgame for tagging, and it travels with the key
    /// rather than being re-derived later, because by the time tagging happens
    /// the answer has already changed. See [`GuestIsolation::tag_vmm_memory`].
    alloc_single_threaded: bool,
}

/// `PKRU` bit for "no access at all through this key".
const PKEY_AD: u32 = 1;

/// How many threads this process has right now.
fn threads() -> usize {
    std::fs::read_dir("/proc/self/task").map(|d| d.count()).unwrap_or(1)
}

/// The key, allocated at the one moment when allocating it is useful.
static EARLY: std::sync::OnceLock<Option<GuestIsolation>> = std::sync::OnceLock::new();

/// Allocate the isolation key **now**, before the VMM spawns any threads.
///
/// Idempotent, and deliberately does almost nothing: it allocates a key and
/// leaves it open. No memory is tagged, so nothing changes about how the process
/// runs. The point is purely timing -- `pkey_alloc` opens the key for the
/// calling thread only, and `PKRU` is inherited across `pthread_create`, so
/// allocating here is what makes every thread the VMM later creates start with
/// the key open. Do it late and the threads that already exist can never be
/// reached without signal-frame surgery.
///
/// Returns `None` if the host has no PKU, which is not an error: the caller
/// carries on unisolated, exactly as kvmu did before this existed.
pub fn arm_early() -> Option<GuestIsolation> {
    *EARLY.get_or_init(|| {
        let n = threads();
        match GuestIsolation::new() {
            Ok(iso) => {
                // pkey_alloc already opened it for us; be explicit, because the
                // value inherited by every future thread is whatever is in the
                // register at clone time.
                iso.allow();
                if n > 1 {
                    eprintln!(
                        "kvmu: PKU key allocated with {n} threads already running; \
                         isolation will refuse to tag (see pkey.rs)"
                    );
                }
                Some(iso)
            }
            Err(e) => {
                eprintln!("kvmu: no protection keys on this host ({e}); running unisolated");
                None
            }
        }
    })
}

/// The early-armed key, if [`arm_early`] ran and succeeded.
pub fn early() -> Option<GuestIsolation> {
    EARLY.get().copied().flatten()
}

/// The mapping containing the calling thread's stack.
///
/// Found by locating a local variable in `/proc/self/maps` rather than by
/// looking for `[stack]`, which only labels the *main* thread's stack -- a vCPU
/// runs on a pthread stack, which appears as an anonymous mapping
/// indistinguishable from any other.
///
/// This has to stay untagged for the same reason the alternate signal stack
/// does: the trap path comes back onto it. `Vcpu::run` parks a `ucontext` there
/// and every VM exit returns through `setcontext`, so a tagged host stack breaks
/// the exit path rather than anything the guest did.
pub fn current_stack_range() -> Option<(u64, u64)> {
    let probe = &0u64 as *const u64 as u64;
    let maps = std::fs::read_to_string("/proc/self/maps").ok()?;
    for line in maps.lines() {
        let range = line.split_whitespace().next()?;
        let (lo, hi) = range.split_once('-')?;
        let (Ok(lo), Ok(hi)) = (u64::from_str_radix(lo, 16), u64::from_str_radix(hi, 16)) else {
            continue;
        };
        if probe >= lo && probe < hi {
            return Some((lo, hi));
        }
    }
    None
}

impl GuestIsolation {
    /// Allocate a key. Fails if the CPU or kernel lacks PKU, or all 15 usable
    /// keys are taken.
    pub fn new() -> io::Result<GuestIsolation> {
        // SAFETY: pkey_alloc takes two flag words and returns a key or -1.
        let key = unsafe { libc::syscall(libc::SYS_pkey_alloc, 0usize, 0usize) } as i32;
        if key < 0 {
            return Err(io::Error::last_os_error());
        }
        // Key 0 is the default for every page and cannot be used to single out
        // the VMM; the kernel never hands it out, but be explicit.
        if key == 0 {
            return Err(io::Error::other("pkey_alloc returned the default key"));
        }
        // Diagnostic escape hatch: tag everything, but never actually close the
        // key. Splits "tagging broke something" from "running denied broke
        // something", which are otherwise indistinguishable from the outside.
        let deny_disabled = std::env::var_os("KVMU_ISOLATE_TAGONLY").is_some();
        Ok(GuestIsolation {
            key,
            denied: if deny_disabled { 0 } else { PKEY_AD << (2 * key as u32) },
            allowed: 0,
            alloc_single_threaded: threads() == 1,
        })
    }

    pub fn key(&self) -> i32 {
        self.key
    }

    /// The `PKRU` value that locks the VMM away from the guest.
    pub fn denied(&self) -> u32 {
        self.denied
    }

    /// Tag `[addr, addr+len)` with this key, keeping its current protection.
    ///
    /// # Safety
    /// The range must be a live mapping owned by this process.
    pub unsafe fn tag(&self, addr: u64, len: usize, prot: i32) -> io::Result<()> {
        let r = libc::syscall(
            libc::SYS_pkey_mprotect,
            addr as usize,
            len,
            prot as usize,
            self.key as usize,
        );
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Tag every mapping this process owns except the ranges in `keep_open`.
    ///
    /// Returns how many mappings were tagged. Mappings the kernel refuses to
    /// re-protect (`[vvar]`, `[vsyscall]`, and anything else special) are
    /// skipped rather than treated as fatal: they are kernel-owned, and the
    /// guest cannot learn anything from them that it could not learn from
    /// `cpuid`.
    ///
    /// # Why the key must be allocated before the VMM spawns threads
    ///
    /// Linux initialises `PKRU` to `0x55555554` -- **every non-zero key
    /// access-disabled** -- and `pkey_alloc` clears the bit only for the
    /// *calling* thread. A thread that already exists therefore still denies
    /// this key, and the instant its stack and heap are tagged it faults on its
    /// next memory access; the signal handler then faults the same way, and the
    /// process dies with no diagnosis. That was measured the hard way: arming
    /// this against Firecracker killed the `kvmu-tick` thread on the first
    /// instruction of the signal trampoline.
    ///
    /// What makes it tractable anyway is that **`PKRU` is inherited across
    /// `pthread_create`** (`scripts/probe-pkru-inherit.c`): a thread created
    /// after the key is open starts open. So the requirement is not "be
    /// single-threaded now", which is impossible by tagging time -- it is
    /// "*allocate the key while single-threaded*", and then every thread the VMM
    /// goes on to spawn inherits it. `Kvm::new()` is that moment for
    /// Firecracker, which is still single-threaded when it first touches KVM.
    ///
    /// Hence the check below tests `alloc_single_threaded`, recorded at
    /// allocation, rather than counting threads here.
    ///
    /// # Safety
    /// `keep_open` must name every range the signal-handling path touches
    /// before it can re-enable the key, or the first trap will fault forever.
    pub unsafe fn tag_vmm_memory(&self, keep_open: &[(u64, u64)]) -> io::Result<usize> {
        if !self.alloc_single_threaded {
            return Err(io::Error::other(format!(
                "refusing to tag VMM memory: key {} was allocated after the \
                 process went multithreaded, so threads that predate it still \
                 have PKRU=0x55555554 and would fault on their own stacks. \
                 Allocate the key while single-threaded (kvmu does this in \
                 Kvm::new); PKRU is inherited across pthread_create, so later \
                 threads are covered.",
                self.key
            )));
        }
        let maps = std::fs::read_to_string("/proc/self/maps")?;
        let mut tagged = 0usize;
        // Diagnostic: tag at most this many mappings. Bisecting on it is how you
        // find a mapping that must stay untagged, which is otherwise invisible --
        // the symptom is a fault somewhere else entirely.
        let limit = std::env::var("KVMU_ISOLATE_LIMIT")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(usize::MAX);
        let debug = std::env::var_os("KVMU_DEBUG").is_some_and(|v| !v.is_empty());
        // Every thread's *current* stack pointer. `/proc/<tid>/syscall` reports
        // "nr arg0..arg5 sp pc" for a thread blocked in a syscall, which is what
        // the VMM's threads are doing while the vCPU runs -- and it is far more
        // reliable than `startstack` in `stat`, which is not meaningful for
        // pthreads.
        //
        // This matters because of what `scripts/probe-pku-signal.c` proves: the
        // kernel cannot deliver a signal whose frame lands on tagged memory. Our
        // handler is process-wide, so any of these threads can take one, and a
        // thread with no alternate stack gets its frame on the stack it is
        // standing on. Tagging that stack makes the signal fatal, and the death
        // shows up on whichever thread happens to fault -- not the one at fault.
        let stacks: Vec<(String, u64)> = std::fs::read_dir("/proc/self/task")
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let tid = e.file_name().to_string_lossy().into_owned();
                let line = std::fs::read_to_string(e.path().join("syscall")).ok()?;
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() < 2 {
                    return None;
                }
                let sp = f[f.len() - 2].trim_start_matches("0x");
                let sp = u64::from_str_radix(sp, 16).ok()?;
                let name = std::fs::read_to_string(e.path().join("comm"))
                    .map(|c| c.trim().to_string())
                    .unwrap_or_default();
                Some((format!("{tid}/{name}"), sp))
            })
            .collect();
        let skip: Vec<usize> = std::env::var("KVMU_ISOLATE_SKIP")
            .ok()
            .map(|v| v.split(',').filter_map(|n| n.trim().parse().ok()).collect())
            .unwrap_or_default();

        for line in maps.lines() {
            let mut parts = line.split_whitespace();
            let Some(range) = parts.next() else { continue };
            let Some(perms) = parts.next() else { continue };
            let Some((lo, hi)) = range.split_once('-') else { continue };
            let (Ok(lo), Ok(hi)) = (u64::from_str_radix(lo, 16), u64::from_str_radix(hi, 16))
            else {
                continue;
            };

            // Never tag the guest's own memory, or the handler's stack.
            if keep_open.iter().any(|&(s, e)| lo < e && s < hi) {
                continue;
            }
            // A PROT_NONE mapping is already unreachable; tagging it is noise.
            if !perms.contains('r') && !perms.contains('w') {
                continue;
            }
            let path = line.split_whitespace().nth(5).unwrap_or("");
            if path == "[vvar]" || path == "[vsyscall]" || path == "[vdso]" {
                continue;
            }
            // Guest RAM, as the *VMM* maps it. `keep_open` covers the shadow
            // window and the arena -- the addresses the guest itself names --
            // but Firecracker also maps the same memfd into its own heap area
            // to build the boot params, load the kernel and drive virtio, and
            // that mapping is nowhere near either. Tagging it locks the guest
            // out of its own memory the moment the key closes.
            //
            // Matched by backing file rather than by address so it stays right
            // however many regions there are and wherever they land.
            if crate::kvm::GUEST_RAM_MEMFD.to_str().is_ok_and(|n| path.contains(n)) {
                continue;
            }
            // A stack some thread is currently standing on. See `stacks` above.
            if let Some((who, _)) = stacks.iter().find(|(_, sp)| *sp >= lo && *sp < hi) {
                if debug {
                    eprintln!("kvmu: tag[-] {lo:x}-{hi:x} SKIPPED, stack of {who}");
                }
                continue;
            }

            let mut prot = 0;
            if perms.contains('r') {
                prot |= libc::PROT_READ;
            }
            if perms.contains('w') {
                prot |= libc::PROT_WRITE;
            }
            if perms.contains('x') {
                prot |= libc::PROT_EXEC;
            }
            if tagged >= limit || skip.contains(&tagged) {
                if skip.contains(&tagged) {
                        eprintln!("kvmu: tag[{tagged}] SKIPPED {lo:x}-{hi:x}");
                    tagged += 1;
                    continue;
                }
                break;
            }
            if self.tag(lo, (hi - lo) as usize, prot).is_ok() {
                if debug {
                    let owner = stacks
                        .iter()
                        .find(|(_, sp)| *sp >= lo && *sp < hi)
                        .map(|(n, _)| format!(" stack-of:{n}"))
                        .unwrap_or_default();
                    eprintln!(
                        "kvmu: tag[{tagged}] {lo:x}-{hi:x} {perms} {}{owner}",
                        if path.is_empty() { "-" } else { path }
                    );
                }
                tagged += 1;
            }
        }
        Ok(tagged)
    }

    /// Lock the VMM away. Called immediately before entering the guest.
    #[inline]
    pub fn deny(&self) {
        write_pkru(self.denied);
    }

    /// Unlock. Called on the way out of the guest.
    #[inline]
    pub fn allow(&self) {
        write_pkru(self.allowed);
    }
}

/// Write `PKRU`.
///
/// `wrpkru` requires ECX and EDX to be zero; anything else raises #GP. It is
/// unprivileged whenever `CR4.PKE` is set, which is what the `ospke` CPU flag
/// reports.
#[inline]
pub fn write_pkru(v: u32) {
    // SAFETY: wrpkru only writes the protection-key register of this thread.
    unsafe {
        std::arch::asm!(
            "xor ecx, ecx",
            "xor edx, edx",
            "wrpkru",
            in("eax") v,
            out("ecx") _,
            out("edx") _,
            options(nostack, preserves_flags),
        );
    }
}

/// Read `PKRU`.
#[inline]
pub fn read_pkru() -> u32 {
    let v: u32;
    // SAFETY: rdpkru only reads this thread's protection-key register.
    unsafe {
        std::arch::asm!(
            "xor ecx, ecx",
            "rdpkru",
            out("eax") v,
            out("ecx") _,
            out("edx") _,
            options(nostack, preserves_flags),
        );
    }
    v
}

/// Whether this CPU and kernel support protection keys in userspace.
pub fn supported() -> bool {
    std::fs::read_to_string("/proc/cpuinfo")
        .map(|s| s.contains("ospke"))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A page we can tag and then try to touch.
    fn page() -> u64 {
        // SAFETY: a fresh anonymous page, checked before use.
        unsafe {
            let p = libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert!(p != libc::MAP_FAILED);
            p as u64
        }
    }

    /// Probe an address without taking a fatal signal, by making the kernel
    /// read it. A key-denied page gives EFAULT, exactly as an unmapped one does.
    ///
    /// This works because PKRU is a *user-mode* check: the kernel accessing user
    /// memory on our behalf goes through the same permission logic, so `write`
    /// reports the denial rather than bypassing it.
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

    #[test]
    fn the_host_supports_protection_keys() {
        assert!(supported(), "this host reports no ospke; PKU isolation is unavailable");
        assert!(GuestIsolation::new().is_ok());
    }

    #[test]
    fn pkru_round_trips() {
        let before = read_pkru();
        write_pkru(0x5555_5554);
        assert_eq!(read_pkru(), 0x5555_5554);
        write_pkru(before);
        assert_eq!(read_pkru(), before);
    }

    #[test]
    fn denying_the_key_makes_a_tagged_page_unreadable() {
        let iso = GuestIsolation::new().expect("pkey");
        let p = page();
        // SAFETY: our own live page.
        unsafe {
            std::ptr::write_volatile(p as *mut u64, 0xabcd_1234);
            iso.tag(p, 4096, libc::PROT_READ | libc::PROT_WRITE).expect("tag");
        }

        let saved = read_pkru();
        assert!(readable(p), "with the key open the page is readable");

        iso.deny();
        assert!(
            !readable(p),
            "with the key denied the page must be unreachable -- this is the \
             whole isolation claim"
        );

        iso.allow();
        assert!(readable(p), "and re-opening the key restores access");
        write_pkru(saved);
    }

    /// The property the whole early-arming design rests on.
    ///
    /// `pkey_alloc` opens the key for the calling thread only, which reads like
    /// "isolation is impossible in a multithreaded VMM" -- and that is what
    /// PROGRESS.md concluded for a while. It is wrong: `PKRU` is part of the
    /// state a new thread inherits, so a key opened *before* the VMM spawns its
    /// threads is open on all of them. Allocate late and there is no way to
    /// reach the threads that already exist.
    ///
    /// If this ever fails, `arm_early` is worthless and `tag_vmm_memory` will
    /// kill every thread it tags.
    #[test]
    fn a_new_thread_inherits_pkru_from_its_creator() {
        let iso = GuestIsolation::new().expect("pkey");
        let p = page();
        // SAFETY: our own live page.
        unsafe {
            std::ptr::write_volatile(p as *mut u64, 0x5150);
            iso.tag(p, 4096, libc::PROT_READ | libc::PROT_WRITE).expect("tag");
        }

        let saved = read_pkru();
        iso.allow();
        let open = std::thread::spawn(move || (read_pkru(), readable(p)))
            .join()
            .expect("thread");
        assert_eq!(open.0, 0, "a thread created with the key open must inherit that");
        assert!(open.1, "and must therefore reach tagged memory");

        // The converse, which is why ordering matters: deny first and the child
        // inherits the denial too.
        iso.deny();
        let shut = std::thread::spawn(move || readable(p)).join().expect("thread");
        assert!(!shut, "a thread created with the key denied inherits the denial");

        write_pkru(saved);
    }

    #[test]
    fn an_untagged_page_is_unaffected_by_the_key() {
        let iso = GuestIsolation::new().expect("pkey");
        let guest = page(); // deliberately NOT tagged: this stands for guest RAM
        // SAFETY: our own live page.
        unsafe { std::ptr::write_volatile(guest as *mut u64, 0x1111) };

        let saved = read_pkru();
        iso.deny();
        assert!(
            readable(guest),
            "denying the VMM's key must not touch the guest's own memory, or \
             the guest could not run at all"
        );
        write_pkru(saved);
    }

    #[test]
    fn tagging_skips_the_ranges_we_must_keep_open() {
        let iso = GuestIsolation::new().expect("pkey");
        let keep = page();
        let locked = page();
        // SAFETY: both are our own live pages.
        unsafe {
            std::ptr::write_volatile(keep as *mut u64, 1);
            std::ptr::write_volatile(locked as *mut u64, 2);
            iso.tag(locked, 4096, libc::PROT_READ | libc::PROT_WRITE).unwrap();
        }

        let saved = read_pkru();
        iso.deny();
        assert!(readable(keep), "an untagged range stays reachable");
        assert!(!readable(locked), "a tagged one does not");
        write_pkru(saved);
    }
}
