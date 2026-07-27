#!/usr/bin/env python3
"""Fix arch/x86/kernel/head64.c for the kvmu low-half layout.

Early boot hard-codes "the kernel lives in the top PGD/PUD slot" in four places.
With kernel text at 1GB the kernel's PGD slot becomes 0 -- the same slot the
identity mapping uses -- so the identity mapping silently overwrites the kernel
mapping and the CPU triple-faults before the early console exists.

Each edit below replaces a hard-coded index with one derived from
__START_KERNEL_map, which reduces to the original value on a stock layout.
"""
import sys

path = sys.argv[1]
src = open(path).read()
applied = []


def sub(tag, old, new):
    global src
    if old not in src:
        sys.exit(f"FAILED: pattern not found for {tag!r} (kernel version drift?)")
    src = src.replace(old, new, 1)
    applied.append(tag)


# 1. level3_kernel_pgt fixups. Stock: pud_index(0xffffffff80000000) == 510, so
#    the derived form is identical upstream but follows the layout when moved.
sub("level3_kernel_pgt relocation",
    """	pud = fixup_pointer(&level3_kernel_pgt, physaddr);
	pud[510] += load_delta;
	pud[511] += load_delta;""",
    """	pud = fixup_pointer(&level3_kernel_pgt, physaddr);
	pud[pud_index(__START_KERNEL_map)] += load_delta;
	pud[pud_index(__START_KERNEL_map) + 1] += load_delta;""")

# 2. The identity mapping must not install a fresh PUD over the kernel's PGD
#    entry when both land in the same slot. Reuse level3_kernel_pgt instead:
#    identity needs PUD slot 0 (phys 0x1000000) and the kernel occupies PUD
#    slot 1 (virt 0x41000000), so they coexist in one table.
sub("identity PGD slot collision",
    """		i = (physaddr >> PGDIR_SHIFT) % PTRS_PER_PGD;
		pgd[i + 0] = (pgdval_t)pud + pgtable_flags;
		pgd[i + 1] = (pgdval_t)pud + pgtable_flags;
	}""",
    """		i = (physaddr >> PGDIR_SHIFT) % PTRS_PER_PGD;
		if (i == pgd_index(__START_KERNEL_map)) {
			/*
			 * kvmu low-half layout: the identity mapping and the
			 * kernel mapping share a PGD slot. Reuse the kernel's
			 * PUD table rather than installing a fresh one over
			 * the entry written above.
			 */
			pud = fixup_pointer(&level3_kernel_pgt, physaddr);
		} else {
			pgd[i + 0] = (pgdval_t)pud + pgtable_flags;
			pgd[i + 1] = (pgdval_t)pud + pgtable_flags;
		}
	}""")

# 3. The "+1" PUD entry is defensive (wraparound), per the comment upstream.
#    Skip it when it would overwrite the kernel's own entry in the shared table.
sub("identity PUD entry collision",
    """	i = physaddr >> PUD_SHIFT;
	pud[(i + 0) % PTRS_PER_PUD] = (pudval_t)pmd + pgtable_flags;
	pud[(i + 1) % PTRS_PER_PUD] = (pudval_t)pmd + pgtable_flags;""",
    """	i = physaddr >> PUD_SHIFT;
	pud[(i + 0) % PTRS_PER_PUD] = (pudval_t)pmd + pgtable_flags;
	if ((i + 1) % PTRS_PER_PUD != pud_index(__START_KERNEL_map))
		pud[(i + 1) % PTRS_PER_PUD] = (pudval_t)pmd + pgtable_flags;""")

# 4. "Wipe all early page tables except for the kernel symbol map" assumed that
#    map is the last PGD entry. Preserve whichever slot it actually occupies.
sub("reset_early_page_tables",
    """	memset(early_top_pgt, 0, sizeof(pgd_t)*(PTRS_PER_PGD-1));""",
    """	pgd_t kernel_map = early_top_pgt[pgd_index(__START_KERNEL_map)];

	memset(early_top_pgt, 0, sizeof(pgd_t)*PTRS_PER_PGD);
	early_top_pgt[pgd_index(__START_KERNEL_map)] = kernel_map;""")

# 5. Handover of the kernel high mapping to the final top-level table.
sub("init_top_pgt handover",
    """	init_top_pgt[511] = early_top_pgt[511];""",
    """	init_top_pgt[pgd_index(__START_KERNEL_map)] =
		early_top_pgt[pgd_index(__START_KERNEL_map)];""")

open(path, "w").write(src)
for a in applied:
    print(f"    patched: {a}")
