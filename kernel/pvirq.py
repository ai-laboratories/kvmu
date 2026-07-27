#!/usr/bin/env python3
"""Paravirtualise the interrupt flag for a kvmu guest.

kvmu runs the guest kernel natively in host ring 3. `cli` and `sti` are
privileged there, so they fault and kvmu intercepts them -- but `pushf` and
`popf` are *not* privileged and do not fault:

  * `pushf` returns the **host's** EFLAGS, in which IF is always 1. So
    `irqs_disabled()`, which is `pushf; pop`, can never see the IF the guest
    just cleared. `start_kernel()` catches this immediately after `sched_init()`
    and panics with "Interrupts were enabled *very* early, fixing it".
  * `popf` silently discards IF, so `local_irq_restore()` never re-enables
    anything and, after the first `local_irq_save()`, interrupts would stay off
    for good.

Neither can be trapped, so IF has to live in memory both sides can reach. This
is the same shape as Xen's `vcpu_info->evtchn_upcall_mask`: a plain load or
store on the fast path, and a trap only when kvmu is actually holding an
interrupt it could not deliver.

Everything is gated on a runtime flag that only kvmu sets (detected via CPUID
leaf 0x40000010), so the resulting vmlinux still boots unmodified on real KVM
and on bare metal, which is what keeps the known-good reference intact.

Usage: kernel/pvirq.py /path/to/linux-source
"""
import sys

src_dir = sys.argv[1] if len(sys.argv) > 1 else sys.exit("usage: pvirq.py <linux-source-dir>")
applied = []


def patch(path, edits):
    full = f"{src_dir}/{path}"
    text = open(full).read()
    for tag, old, new in edits:
        if new in text:
            sys.exit(f"FAILED: {tag!r} already applied -- run once on a clean tree")
        if old not in text:
            sys.exit(f"FAILED: pattern not found for {tag!r} (kernel version drift?)")
        text = text.replace(old, new, 1)
        applied.append(f"{path}: {tag}")
    open(full, "w").write(text)


# --- 1. The accessors themselves ------------------------------------------
#
# Deliberately built from `volatile` accesses and bare `asm` barriers rather
# than READ_ONCE/WRITE_ONCE/barrier(): asm/irqflags.h is included extremely
# early and from headers that linux/compiler.h itself depends on, so pulling in
# more machinery here risks an include cycle. `bool` comes from the
# <linux/types.h> already included in this block, X86_EFLAGS_IF from the
# <asm/processor-flags.h> at the top of the file.
patch("arch/x86/include/asm/irqflags.h", [
    ("kvmu paravirt IF accessors",
     """#ifndef __ASSEMBLY__
#include <linux/types.h>

static __always_inline unsigned long arch_local_save_flags(void)
{
	return native_save_fl();
}

static __always_inline void arch_local_irq_disable(void)
{
	native_irq_disable();
}

static __always_inline void arch_local_irq_enable(void)
{
	native_irq_enable();
}
""",
     """#ifndef __ASSEMBLY__
#include <linux/types.h>

/*
 * kvmu paravirt interrupt flag.
 *
 * Under kvmu this kernel executes natively in host ring 3, where `pushf`
 * reads the host's IF (always 1) and `popf` drops IF silently. Neither
 * instruction faults, so neither can be intercepted, and the guest's real IF
 * has to live in memory that kvmu can read and write too.
 *
 *   flag     1 = the guest is willing to take interrupts
 *   pending  1 = kvmu is holding one it could not deliver
 *   cpl      the ring the guest believes it is in: 0 or 3
 *
 * `pending` is what keeps the fast path free of exits: re-enabling interrupts
 * is a plain store, which gives kvmu no chance to hand over what it held off,
 * so the guest checks this word and executes `sti` (which does fault, and which
 * kvmu delivers on) only when something is actually waiting.
 *
 * kvmu_pv_irq_on is false on real KVM and on bare metal, where the native
 * cli/sti/pushf path is the correct one -- the same vmlinux boots on both.
 */
struct kvmu_pv_irq {
	unsigned long flag;
	unsigned long pending;
	unsigned long cpl;
};
extern struct kvmu_pv_irq kvmu_pv_irq;
extern bool kvmu_pv_irq_on;

#define kvmu_pv_irq_word(m)	(*(volatile unsigned long *)&kvmu_pv_irq.m)
#define kvmu_pv_irq_barrier()	asm volatile("" : : : "memory")

static __always_inline unsigned long arch_local_save_flags(void)
{
	unsigned long flags = native_save_fl();

	if (kvmu_pv_irq_on) {
		if (kvmu_pv_irq_word(flag))
			flags |= X86_EFLAGS_IF;
		else
			flags &= ~X86_EFLAGS_IF;
	}
	return flags;
}

static __always_inline void arch_local_irq_disable(void)
{
	if (kvmu_pv_irq_on) {
		kvmu_pv_irq_word(flag) = 0;
		kvmu_pv_irq_barrier();
	} else {
		native_irq_disable();
	}
}

static __always_inline void arch_local_irq_enable(void)
{
	if (kvmu_pv_irq_on) {
		kvmu_pv_irq_word(flag) = 1;
		kvmu_pv_irq_barrier();
		/* Collect anything kvmu held off while we were masked. */
		if (kvmu_pv_irq_word(pending))
			native_irq_enable();
	} else {
		native_irq_enable();
	}
}
"""),
])

# --- 2. The word itself, plus detection and handover -----------------------
#
# .data, not .bss: clear_bss() runs inside x86_64_start_kernel() and the
# variables must survive it no matter where the init call ends up.
patch("arch/x86/kernel/head64.c", [
    ("kvmu_pv_irq storage + probe",
     """asmlinkage __visible void __init x86_64_start_kernel(char * real_mode_data)
{""",
     """/*
 * The guest-visible interrupt flag kvmu and this kernel share. See
 * <asm/irqflags.h>. Placed in .data so clear_bss() cannot reach it.
 */
struct kvmu_pv_irq kvmu_pv_irq __section(".data") = { 0, 0, 0 };
bool kvmu_pv_irq_on __section(".data") = false;

/*
 * Detect kvmu by writing the paravirt word's physical address to MSR
 * 0x4b564d20 and reading it back.
 *
 * Deliberately *not* CPUID. CPUID faulting is an Intel-only feature
 * (MSR_MISC_FEATURES_ENABLES), so on an AMD host kvmu cannot intercept `cpuid`
 * at all and the guest would see the host CPU -- no signature leaf, no
 * handshake, and then a panic at the first `irqs_disabled()` check. `wrmsr` is
 * privileged on every x86-64 vendor, so this probe works everywhere.
 *
 * Both accesses are the _safe variants: on real KVM or bare metal an unknown
 * MSR raises #GP, which the exception table turns into an error return. And if
 * a hypervisor silently ignores unknown MSRs instead, the read-back check still
 * says "not kvmu". This is why it must run *after* idt_setup_early_handler().
 */
static void __init kvmu_pv_irq_init(void)
{
	unsigned long pa;
	unsigned long long back = 0;

	/* Interrupts are off this early; say so before kvmu starts reading. */
	kvmu_pv_irq.flag = 0;
	kvmu_pv_irq.pending = 0;
	kvmu_pv_irq.cpl = 0;
	pa = __pa_symbol(&kvmu_pv_irq);

	if (wrmsrl_safe(0x4b564d20U, pa))
		return;
	if (rdmsrl_safe(0x4b564d20U, &back) || back != pa)
		return;

	/*
	 * Decline FSGSBASE for ourselves.
	 *
	 * kvmu tracks the guest's FS base so it can reload it on entry, and
	 * `wrfsbase` is *unprivileged*: a guest that uses it changes the real
	 * base without trapping, kvmu's copy goes stale, and the next resume
	 * installs the old value over it -- userspace then faults on its first
	 * `%fs:0`. The same applies to `wrgsbase`, which additionally replaces
	 * the `swapgs` that kvmu uses to observe ring changes.
	 *
	 * Hiding the bit in CPUID works only where `cpuid` can be intercepted,
	 * which is an **Intel-only** capability (CPUID faulting). Declining it
	 * here instead is vendor-neutral and needs nothing from the hypervisor:
	 * this runs long before identify_cpu() applies cpu_caps_cleared.
	 */
	setup_clear_cpu_cap(X86_FEATURE_FSGSBASE);

	/*
	 * Same argument for everything else kvmu does not implement. Its CPUID
	 * table omits these, but that table is only authoritative where `cpuid`
	 * can be intercepted; declining them here holds on any vendor.
	 *
	 * XSAVE: kvmu does not manage extended state across a trap, and Linux's
	 * dependency table clears AVX and the rest with it.
	 * X2APIC: no IPI support, and there is only one vCPU.
	 */
	setup_clear_cpu_cap(X86_FEATURE_XSAVE);
	setup_clear_cpu_cap(X86_FEATURE_X2APIC);

	/* Only now may the accessors use the word: kvmu knows where it is. */
	kvmu_pv_irq_on = true;
}

asmlinkage __visible void __init x86_64_start_kernel(char * real_mode_data)
{"""),
    ("kvmu_pv_irq_init call site",
     """	idt_setup_early_handler();
""",
     """	idt_setup_early_handler();

	/*
	 * After the early IDT, because the probe uses the _safe MSR accessors
	 * and needs #GP to reach an exception-table fixup rather than triple
	 * faulting; and before anything calls local_irq_disable() and expects
	 * irqs_disabled() to agree with it.
	 */
	kvmu_pv_irq_init();
"""),
])

# --- 3. Publish the ring the guest is in -----------------------------------
#
# kvmu cannot see this transition for itself. The guest returns to userspace
# with an `iretq` whose target CS has RPL 3, and that does **not** fault: kvmu
# already runs the guest in host ring 3, so it is a same-privilege return and
# executes natively. (Kernel-to-kernel `iret` does trap, because returning to
# RPL 0 is illegal at CPL 3 -- only the userspace direction is invisible.)
#
# So the guest says so itself, at the two hooks Linux already calls on every
# kernel/user boundary. Both are __always_inline and cost one store.
patch("arch/x86/include/asm/entry-common.h", [
    ("publish CPL on exit to user mode",
     """static __always_inline void arch_exit_to_user_mode(void)
{
	mds_user_clear_cpu_buffers();
}""",
     """static __always_inline void arch_exit_to_user_mode(void)
{
	mds_user_clear_cpu_buffers();
	/* kvmu: the `iretq` after this is invisible to the monitor. */
	if (kvmu_pv_irq_on)
		kvmu_pv_irq_word(cpl) = 3;
}"""),
    ("publish CPL on entry from user mode",
     """static __always_inline void arch_enter_from_user_mode(struct pt_regs *regs)
{""",
     """static __always_inline void arch_enter_from_user_mode(struct pt_regs *regs)
{
	/* kvmu: back in the kernel. Paired with arch_exit_to_user_mode(). */
	if (kvmu_pv_irq_on)
		kvmu_pv_irq_word(cpl) = 0;
"""),
    ("irqflags for the shared word",
     "#include <asm/nospec-branch.h>",
     "#include <asm/nospec-branch.h>\n#include <asm/irqflags.h>"),
])

for a in applied:
    print(f"    patched: {a}")
