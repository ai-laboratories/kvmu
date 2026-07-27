#!/bin/bash
# Move the x86-64 kernel memory layout into the low half of the address space.
#
# Why: kvmu executes guest kernel code natively in host ring 3. Host userspace
# cannot map above 2^47, so a stock kernel at 0xffff8880.../0xffffffff81000000
# can neither be executed nor have its pointers dereferenced. Relocating the
# whole layout below 2^47 removes the need for any binary translation.
#
# Layout (all < 2^47 = 128TB):
#
#   0x0000_0000_4000_0000  __START_KERNEL_map   kernel text base (1GB)
#   0x0000_0000_4100_0000  kernel text          (+ CONFIG_PHYSICAL_START)
#   0x0000_0000_6000_0000  MODULES_VADDR        text + KERNEL_IMAGE_SIZE
#   0x0000_0000_8000_0000  MODULES_END          (2GB)
#   0x0000_1000_0000_0000  PAGE_OFFSET          direct map (16TB)
#   0x0000_2000_0000_0000  VMALLOC_START        (32TB)
#   0x0000_3000_0000_0000  VMEMMAP_START        (48TB)
#   0x0000_0fff_ffff_f000  TASK_SIZE_MAX        guest userspace ceiling
#
# Keeping all kernel text below 2GB is what lets the build switch from
# -mcmodel=kernel (which assumes text in the top 2GB, i.e. negative addresses)
# to -mcmodel=small (which assumes the low 2GB). Runtime pointers such as the
# direct map live in registers and are unaffected by the code model.
#
# Guest userspace is confined to [2GB, 16TB) via mmap_min_addr so that it cannot
# collide with the kernel text region. That makes the guest PIE-only: a
# non-relocatable ET_EXEC linked at 0x400000 would land inside kernel space.
#
# Usage: kernel/lowhalf.sh /path/to/linux-source
set -euo pipefail

SRC="${1:?usage: lowhalf.sh <linux-source-dir>}"
cd "$SRC"

START_KERNEL_MAP=0x0000000040000000
PAGE_OFFSET=0x0000100000000000
VMALLOC_BASE=0x0000200000000000
VMEMMAP_BASE=0x0000300000000000
MODULES_END=0x0000000080000000
TASK_SIZE=0x00000ffffffff000

P=arch/x86/include/asm/page_64_types.h
T=arch/x86/include/asm/pgtable_64_types.h
H=arch/x86/include/asm/page_64.h
M=arch/x86/Makefile
F=arch/x86/include/asm/fixmap.h
G=arch/x86/include/asm/pgtable.h
C=security/commoncap.c

echo "==> $P"
sed -i "s|#define __PAGE_OFFSET_BASE_L4\t_AC(0xffff888000000000, UL)|#define __PAGE_OFFSET_BASE_L4\t_AC($PAGE_OFFSET, UL)|" $P
sed -i "s|#define __START_KERNEL_map\t_AC(0xffffffff80000000, UL)|#define __START_KERNEL_map\t_AC($START_KERNEL_MAP, UL)|" $P
# Userspace must stop below PAGE_OFFSET rather than at 2^47.
sed -i "s|#define task_size_max()\t\t((_AC(1,UL) << __VIRTUAL_MASK_SHIFT) - PAGE_SIZE)|#define task_size_max()\t\t_AC($TASK_SIZE, UL)|" $P
sed -i "s|#define DEFAULT_MAP_WINDOW\t((1UL << 47) - PAGE_SIZE)|#define DEFAULT_MAP_WINDOW\t_AC($TASK_SIZE, UL)|" $P

echo "==> $T"
sed -i "s|#define __VMALLOC_BASE_L4\t0xffffc90000000000UL|#define __VMALLOC_BASE_L4\t${VMALLOC_BASE}UL|" $T
sed -i "s|#define __VMEMMAP_BASE_L4\t0xffffea0000000000UL|#define __VMEMMAP_BASE_L4\t${VMEMMAP_BASE}UL|" $T
sed -i "s|# define MODULES_END\t\t_AC(0xffffffffff000000, UL)|# define MODULES_END\t\t_AC($MODULES_END, UL)|" $T
sed -i "s|# define MODULES_END\t\t_AC(0xfffffffffe000000, UL)|# define MODULES_END\t\t_AC($MODULES_END, UL)|" $T

echo "==> $F  (fixmap: follow kernel text instead of the top of the address space)"
# The fixmap is the one kernel region whose base is *not* a relocatable
# constant: it hangs off VSYSCALL_ADDR (0xffffffffff600000), which is ABI and
# cannot move. head_64.S links level2_fixmap_pgt into
# level3_kernel_pgt[pud_index(__START_KERNEL_map) + 1], so the fixmap's real
# home is simply "the PUD slot above kernel text" -- and once __START_KERNEL_map
# moves, so must FIXADDR_TOP. The 8MB below the top of that slot are the four
# zero PMD entries head_64.S reserves ("6 MB reserved space + a 2MB hole").
# On a stock layout this expression still evaluates to 0xffffffffff7ff000.
python3 - "$F" <<'PYEOF'
import sys
path = sys.argv[1]
s = open(path).read()
old = """#define FIXADDR_TOP	(round_up(VSYSCALL_ADDR + PAGE_SIZE, 1<<PMD_SHIFT) - \\
			 PAGE_SIZE)"""
new = """/*
 * kvmu low-half layout: pin the fixmap to the PUD slot immediately above
 * kernel text, which is where head_64.S actually links level2_fixmap_pgt.
 * Reduces to the upstream 0xffffffffff7ff000 on a stock layout.
 */
#define FIXADDR_TOP	((__START_KERNEL_map + 2 * PUD_SIZE) - \\
			 (8 * 1024 * 1024) - PAGE_SIZE)"""
if old not in s:
    sys.exit("FAILED: FIXADDR_TOP definition not found (kernel version drift?)")
open(path, "w").write(s.replace(old, new))
print("    patched FIXADDR_TOP")
PYEOF

echo "==> $T  (cpu_entry_area: give it the PUD slot above the fixmap)"
# cpu_entry_area holds the GDT, entry stacks and TSS, so it is mapped on every
# CPU on every kernel entry. Upstream nails it to PGD slot -4. Move it to the
# 1GB slot above the fixmap; that lives under the same PGD entry as kernel text
# (level3_kernel_pgt), which set_pte_vaddr() requires to already exist.
python3 - "$T" <<'PYEOF'
import sys
path = sys.argv[1]
s = open(path).read()
old = """#define CPU_ENTRY_AREA_PGD	_AC(-4, UL)
#define CPU_ENTRY_AREA_BASE	(CPU_ENTRY_AREA_PGD << P4D_SHIFT)"""
new = """#define CPU_ENTRY_AREA_PGD	_AC(-4, UL)
/*
 * kvmu low-half layout: the slot above the fixmap, sharing kernel text's PGD
 * entry. CPU_ENTRY_AREA_PGD is unused here but kept for dump_pagetables.
 */
#define CPU_ENTRY_AREA_BASE	(__START_KERNEL_map + 3 * PUD_SIZE)"""
if old not in s:
    sys.exit("FAILED: CPU_ENTRY_AREA_BASE definition not found (kernel version drift?)")
open(path, "w").write(s.replace(old, new))
print("    patched CPU_ENTRY_AREA_BASE")
PYEOF

echo "==> $G  (KERNEL_PGD_BOUNDARY must cover kernel text, not just the direct map)"
# pgd_ctor() seeds every new process page table with
#   clone_pgd_range(pgd + KERNEL_PGD_BOUNDARY, swapper_pg_dir + ..., KERNEL_PGD_PTRS)
# i.e. one *contiguous* run of PGD slots starting at pgd_index(PAGE_OFFSET).
# Upstream that is safe because kernel text sits above the direct map. Here
# -mcmodel=small forces text into the low 2GB, i.e. PGD slot 0, far *below*
# the direct map at 16TB -- so the upstream range would leave every userspace
# process without a mapping for the kernel it is about to trap into.
# Start the clone at whichever region comes first. Guest userspace is kept out
# of PGD slot 0 by mmap_min_addr (see lowhalf.config), so slot 0 stays purely
# kernel and can be shared by every process.
python3 - "$G" <<'PYEOF'
import sys
path = sys.argv[1]
s = open(path).read()
old = "#define KERNEL_PGD_BOUNDARY	pgd_index(PAGE_OFFSET)"
new = """/*
 * kvmu low-half layout: kernel text is below the direct map, so the cloned
 * range has to start at the lower of the two. Reduces to pgd_index(PAGE_OFFSET)
 * on a stock layout.
 */
#define KERNEL_PGD_BOUNDARY						\\
	(pgd_index(PAGE_OFFSET) < pgd_index(__START_KERNEL_map)		\\
		? pgd_index(PAGE_OFFSET) : pgd_index(__START_KERNEL_map))"""
if old not in s:
    sys.exit("FAILED: KERNEL_PGD_BOUNDARY definition not found (kernel version drift?)")
open(path, "w").write(s.replace(old, new))
print("    patched KERNEL_PGD_BOUNDARY")
PYEOF

echo "==> $C  (make the mmap floor absolute -- it protects the kernel, not just policy)"
# Upstream treats mmap_min_addr as hardening and lets CAP_SYS_RAWIO through.
# Here the floor is a correctness invariant: PGD slot 0 holds kernel text, the
# fixmap and cpu_entry_area in a level3_kernel_pgt that *every* process shares,
# so a user mapping below the floor installs itself in the shared table. It is
# then freed by free_pgtables() when that process exits, taking the kernel's own
# page tables with it. Observed as:
#     bpfilter_umh[124]: segfault at 4018c0 ip 00000000004018c0
#     BUG: non-zero pgtables_bytes on freeing mm: -8192
#     reboot: System halted
# (the built-in UMH is a non-PIE ET_EXEC at 0x400000, and it holds CAP_SYS_RAWIO).
python3 - "$C" <<'PYEOF'
import sys
path = sys.argv[1]
s = open(path).read()
old = """	if (addr < dac_mmap_min_addr) {
		ret = cap_capable(current_cred(), &init_user_ns, CAP_SYS_RAWIO,
				  CAP_OPT_NONE);
		/* set PF_SUPERPRIV if it turns out we allow the low mmap */
		if (ret == 0)
			current->flags |= PF_SUPERPRIV;
	}"""
new = """	/*
	 * kvmu low-half layout: below dac_mmap_min_addr lies the PGD slot that
	 * every process shares with the kernel. Mapping there is memory
	 * corruption, not a privilege question, so there is no CAP_SYS_RAWIO
	 * override.
	 */
	if (addr < dac_mmap_min_addr)
		ret = -EPERM;"""
if old not in s:
    sys.exit("FAILED: cap_mmap_addr body not found (kernel version drift?)")
open(path, "w").write(s.replace(old, new))
print("    patched cap_mmap_addr")
PYEOF

echo "==> $H  (rewrite the carry-flag physical-address trick)"
# Upstream determines "is this a kernel-text address?" with:
#     y = x - __START_KERNEL_map;  x = y + ((x > y) ? phys_base : ...)
# which only works because __START_KERNEL_map is a huge negative constant, so the
# subtraction wraps for direct-map addresses. With a low-half base it silently
# computes the wrong physical address. Replace it with an explicit range test.
python3 - "$H" <<'PYEOF'
import re, sys
path = sys.argv[1]
s = open(path).read()
old = """	unsigned long y = x - __START_KERNEL_map;

	/* use the carry flag to determine if x was < __START_KERNEL_map */
	x = y + ((x > y) ? phys_base : (__START_KERNEL_map - PAGE_OFFSET));

	return x;"""
new = """	/* kvmu low-half layout: __START_KERNEL_map is a small positive value,
	 * so the upstream carry-flag trick no longer distinguishes kernel-text
	 * addresses from direct-map ones. Test the range explicitly.
	 */
	if (x >= __START_KERNEL_map && x < __START_KERNEL_map + KERNEL_IMAGE_SIZE)
		return x - __START_KERNEL_map + phys_base;

	return x - PAGE_OFFSET;"""
if old not in s:
    sys.exit("FAILED: __phys_addr_nodebug body not found (kernel version drift?)")
open(path, "w").write(s.replace(old, new))
print("    patched __phys_addr_nodebug")
PYEOF

A=arch/x86/mm/maccess.c
echo "==> $A  (kernel text is below TASK_SIZE_MAX in this layout)"
# copy_from_kernel_nofault_allowed() decides "is this a kernel address?" with
# `vaddr >= TASK_SIZE_MAX + PAGE_SIZE`, i.e. it assumes every kernel address is
# above the user range. In the low-half layout the direct map, vmalloc and
# vmemmap still are, but the **kernel image and modules are not** -- they sit at
# 1-2GB, far below TASK_SIZE_MAX. So the test rejects every kernel text address
# and copy_from_kernel_nofault() returns -ERANGE for all of them.
#
# The visible cost is that every oops prints "Code: Unable to access opcode
# bytes at 0x..." instead of the instruction bytes, which blinds exactly the
# diagnostic you most want when debugging this port. It also silently disables
# any other nofault read of kernel text (kprobes, ftrace, bpf).
#
# Userspace cannot reach [__START_KERNEL_map, MODULES_END) -- it is held above
# 512GB by CONFIG_DEFAULT_MMAP_MIN_ADDR -- so the range is unambiguously kernel.
sed -i "s|\treturn vaddr >= TASK_SIZE_MAX + PAGE_SIZE \&\&|\tif (vaddr >= __START_KERNEL_map \&\& vaddr < MODULES_END)\n\t\treturn true;\n\n\treturn vaddr >= TASK_SIZE_MAX + PAGE_SIZE \&\&|" $A
sed -i "s|#include <linux/kernel.h>|#include <linux/kernel.h>\n#include <linux/pgtable.h>|" $A

echo "==> $M  (-mcmodel=kernel -> -mcmodel=small, + pin the stack-protector segment)"
# GCC picks the stack-protector canary's segment from the *code model*:
# CM_KERNEL implies %gs, everything else implies %fs (the glibc TLS convention).
# arch/x86/Makefile never states this for x86-64 -- it relies on the default. So
# switching to -mcmodel=small silently rewrites every canary load from
# `mov %gs:0x28,%rax` to `mov %fs:0x28,%rax`, while head_64.S only ever loads
# MSR_GS_BASE. The first canary read then dereferences linear address 0x28 and
# the CPU triple-faults long before any console exists. Pin the segment back.
sed -i "s|KBUILD_CFLAGS += -mcmodel=kernel|KBUILD_CFLAGS += -mcmodel=small\n        KBUILD_CFLAGS += -mstack-protector-guard-reg=gs -mstack-protector-guard-offset=40|" $M

echo
echo "applied. verify:"
grep -n "__START_KERNEL_map\t_AC\|__PAGE_OFFSET_BASE_L4" $P | head -3
grep -n "__VMALLOC_BASE_L4\|__VMEMMAP_BASE_L4" $T | head -3
grep -n "mcmodel" $M
