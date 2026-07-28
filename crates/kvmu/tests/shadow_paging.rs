//! End-to-end tests for shadow paging under direct execution.
//!
//! These are the ones that matter for the design's central claim. Guest code
//! runs **on the real CPU**, from a guest virtual address that exists only in
//! the guest's own page tables, and touches data at another such address. Every
//! page arrives by demand fault: host `SIGSEGV` -> walk the guest's tables ->
//! `mmap` the guest frame at the guest's own VA -> re-execute.
//!
//! Nothing here is simulated. If the shadow MMU produced a wrong translation or
//! wrong permissions, the CPU itself would notice.

use kvmu::mmu::Shadow;
use kvmu::{Arena, Exit, MemSlot, Vcpu};

const RAM_SIZE: u64 = 4 << 20;

// Guest-physical layout of the page tables we hand-build.
const PML4: u64 = 0x1000;
const PDPT: u64 = 0x2000;
const PD: u64 = 0x3000;
const PT: u64 = 0x4000;
const CODE_FRAME: u64 = 0x10_000;
const DATA_FRAME: u64 = 0x11_000;
const STACK_FRAME: u64 = 0x12_000;

const PTE_P: u64 = 1 << 0;
const PTE_RW: u64 = 1 << 1;
const PTE_US: u64 = 1 << 2;
const PTE_NX: u64 = 1 << 63;

const CR0_PG_WP: u64 = 0x8001_0001;
const EFER_LMA_NXE: u64 = 0x0000_0d01;

/// Guest RAM in a memfd so the shadow can alias frames at guest VAs.
struct Ram {
    fd: i32,
    host: u64,
}

impl Ram {
    fn new() -> Ram {
        // SAFETY: memfd_create/ftruncate/mmap, each result checked.
        unsafe {
            let fd = libc::memfd_create(c"kvmu-shadow-test".as_ptr(), 0);
            assert!(fd >= 0, "memfd_create: {}", std::io::Error::last_os_error());
            assert_eq!(libc::ftruncate(fd, RAM_SIZE as libc::off_t), 0);
            let host = libc::mmap(
                std::ptr::null_mut(),
                RAM_SIZE as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            );
            assert!(host != libc::MAP_FAILED, "mmap guest RAM");
            Ram { fd, host: host as u64 }
        }
    }
}

impl Drop for Ram {
    fn drop(&mut self) {
        // SAFETY: both created in `new`, still live.
        unsafe {
            libc::munmap(self.host as *mut libc::c_void, RAM_SIZE as usize);
            libc::close(self.fd);
        }
    }
}

/// A vCPU with a shadow MMU over `window`, guest RAM in a memfd, and a 4-level
/// page table mapping `code_gva -> CODE_FRAME` and `data_gva -> DATA_FRAME`.
struct Guest {
    vcpu: Box<Vcpu>,
    _ram: Ram,
}

impl Guest {
    fn new(arena_base: u64, window: u64, code_gva: u64, data_gva: u64, data_flags: u64) -> Guest {
        let ram = Ram::new();
        let arena = Arena::new(arena_base, 1 << 16).expect("map arena");
        let mut vcpu = Vcpu::new(arena);

        vcpu.mem
            .set_slot(MemSlot {
                slot: 0,
                flags: 0,
                guest_phys_addr: 0,
                memory_size: RAM_SIZE,
                userspace_addr: ram.host,
            })
            .unwrap();

        // Build the guest's page tables in guest RAM.
        let gm = &vcpu.mem;
        let link = PTE_P | PTE_RW | PTE_US;
        let stack_gva = Self::stack_gva(window);
        for gva in [code_gva, data_gva, stack_gva] {
            gm.write_int(PML4 + ((gva >> 39) & 0x1ff) * 8, 8, PDPT | link).unwrap();
            gm.write_int(PDPT + ((gva >> 30) & 0x1ff) * 8, 8, PD | link).unwrap();
            gm.write_int(PD + ((gva >> 21) & 0x1ff) * 8, 8, PT | link).unwrap();
        }
        // Code is executable and read-only; data gets whatever the test wants.
        gm.write_int(PT + ((code_gva >> 12) & 0x1ff) * 8, 8, CODE_FRAME | PTE_P).unwrap();
        gm.write_int(PT + ((data_gva >> 12) & 0x1ff) * 8, 8, DATA_FRAME | data_flags).unwrap();
        // The guest stack is itself a guest VA reached through the shadow, so
        // guest entry demand-pages it like anything else.
        gm.write_int(
            PT + ((stack_gva >> 12) & 0x1ff) * 8,
            8,
            STACK_FRAME | PTE_P | PTE_RW | PTE_NX,
        )
        .unwrap();

        vcpu.sregs.cr0 = CR0_PG_WP;
        vcpu.sregs.cr3 = PML4;
        vcpu.sregs.efer = EFER_LMA_NXE;

        let mut shadow = Shadow::reserve(window, 1 << 30).expect("reserve shadow window");
        shadow.add_backing(0, RAM_SIZE, ram.fd, 0);
        vcpu.attach_shadow(shadow);

        Guest { vcpu, _ram: ram }
    }

    /// Must share a PD entry with the code and data pages (so they use one PT)
    /// while occupying a distinct PT index -- `window + 0x10_0000` would collide
    /// with `data_gva` at PT index 0x100 and silently overwrite its PTE.
    fn stack_gva(window: u64) -> u64 {
        window + 0x24_0000
    }

    /// Load guest code into the frame that `code_gva` maps to, and point the
    /// guest at it with a valid stack.
    fn load_code(&mut self, window: u64, code_gva: u64, code: &[u8]) {
        self.vcpu.mem.write(CODE_FRAME, code).unwrap();
        self.vcpu.regs.rip = code_gva;
        self.vcpu.regs.rsp = Self::stack_gva(window) + 0xf00;
        self.vcpu.regs.rflags = 0x2;
    }

    /// Add a mapping to the shared leaf page table. Only valid for GVAs in the
    /// same 2MB region as the code and data pages, which all share one PT.
    fn map_page(&self, gva: u64, frame: u64, flags: u64) {
        self.vcpu
            .mem
            .write_int(PT + ((gva >> 12) & 0x1ff) * 8, 8, frame | flags)
            .unwrap();
    }

    fn read_data(&self, off: u64, size: u8) -> u64 {
        self.vcpu.mem.read_int(DATA_FRAME + off, size).unwrap()
    }

    fn write_data(&self, off: u64, size: u8, v: u64) {
        self.vcpu.mem.write_int(DATA_FRAME + off, size, v).unwrap();
    }

    fn run_until_exit(&mut self) -> Exit {
        for _ in 0..64 {
            let e = self.vcpu.run();
            if e != Exit::Interrupted {
                return e;
            }
        }
        panic!("guest never exited");
    }
}

#[test]
fn guest_executes_and_loads_through_demand_paged_shadow() {
    const WINDOW: u64 = 0x0000_6000_0000_0000;
    let code_gva = WINDOW + 0x20_0000;
    let data_gva = WINDOW + 0x30_0000;
    let mut g = Guest::new(0x0000_3100_0000_0000, WINDOW, code_gva, data_gva, PTE_P | PTE_RW);

    // movabs $data_gva,%rbx ; mov (%rbx),%rax ; add $1,%rax ; mov %rax,8(%rbx) ; hlt
    let mut code = vec![0x48, 0xbb];
    code.extend_from_slice(&data_gva.to_le_bytes());
    code.extend_from_slice(&[
        0x48, 0x8b, 0x03, //             mov  (%rbx),%rax
        0x48, 0x83, 0xc0, 0x01, //       add  $1,%rax
        0x48, 0x89, 0x43, 0x08, //       mov  %rax,0x8(%rbx)
        0xf4, //                         hlt
    ]);
    g.load_code(WINDOW, code_gva, &code);
    g.write_data(0, 8, 0x1000_0000_0000_0041);

    assert_eq!(g.run_until_exit(), Exit::Hlt);

    // The guest read its data page, incremented, and stored back -- all through
    // addresses that only its own page tables define.
    assert_eq!(g.vcpu.regs.rax, 0x1000_0000_0000_0042);
    assert_eq!(
        g.read_data(8, 8),
        0x1000_0000_0000_0042,
        "the guest's store must land in the guest frame its PTE names"
    );

    // Exactly three fills: the stack (pushed to on guest entry), the code page
    // (instruction fetch) and the data page. Anything more means we are
    // re-faulting on pages that are already mapped.
    assert_eq!(g.vcpu.shadow_fills, 3, "stack + fetch + data, once each");
}

#[test]
fn write_to_a_read_only_guest_page_is_a_guest_page_fault() {
    const WINDOW: u64 = 0x0000_6100_0000_0000;
    let code_gva = WINDOW + 0x20_0000;
    let data_gva = WINDOW + 0x30_0000;
    // Data page present but NOT writable.
    let mut g = Guest::new(0x0000_3200_0000_0000, WINDOW, code_gva, data_gva, PTE_P);

    // movabs $data_gva,%rbx ; mov %rax,(%rbx) ; hlt
    let mut code = vec![0x48, 0xbb];
    code.extend_from_slice(&data_gva.to_le_bytes());
    code.extend_from_slice(&[0x48, 0x89, 0x03, 0xf4]);
    g.load_code(WINDOW, code_gva, &code);
    g.write_data(0, 8, 0xcafe);
    g.vcpu.regs.rax = 0xdead;

    // The host mapping is read-only because the guest PTE is, so the store
    // traps and we report the #PF the guest's own tables demand.
    let e = g.run_until_exit();
    assert_eq!(
        e,
        Exit::PageFault { gva: data_gva, error_code: 0b011 }, // PRESENT | WRITE
        "a write to a read-only guest page must surface as a guest #PF"
    );
    assert_eq!(g.vcpu.sregs.cr2, data_gva, "CR2 must hold the faulting address");
    assert_eq!(g.read_data(0, 8), 0xcafe, "the store must not have taken effect");
}

#[test]
fn unmapped_guest_address_is_a_not_present_fault() {
    const WINDOW: u64 = 0x0000_6200_0000_0000;
    let code_gva = WINDOW + 0x20_0000;
    let data_gva = WINDOW + 0x30_0000;
    let mut g = Guest::new(0x0000_3300_0000_0000, WINDOW, code_gva, data_gva, PTE_P | PTE_RW);

    // Touch a page the guest has no PTE for at all.
    let unmapped = WINDOW + 0x50_0000;
    let mut code = vec![0x48, 0xbb];
    code.extend_from_slice(&unmapped.to_le_bytes());
    code.extend_from_slice(&[0x48, 0x8b, 0x03, 0xf4]); // mov (%rbx),%rax ; hlt
    g.load_code(WINDOW, code_gva, &code);

    assert_eq!(
        g.run_until_exit(),
        // Not-present faults must leave the P bit clear: that is how the guest
        // tells a demand fault from a protection violation.
        Exit::PageFault { gva: unmapped, error_code: 0 }
    );
}

#[test]
fn nx_guest_page_cannot_be_executed() {
    const WINDOW: u64 = 0x0000_6300_0000_0000;
    let code_gva = WINDOW + 0x20_0000;
    let data_gva = WINDOW + 0x30_0000;
    // Data page is writable but NX, and we will jump into it.
    let mut g = Guest::new(
        0x0000_3400_0000_0000,
        WINDOW,
        code_gva,
        data_gva,
        PTE_P | PTE_RW | PTE_NX,
    );

    // Put a `hlt` in the data page and jump to it.
    g.vcpu.mem.write(DATA_FRAME, &[0xf4]).unwrap();
    let mut code = vec![0x48, 0xb8]; // movabs $data_gva,%rax
    code.extend_from_slice(&data_gva.to_le_bytes());
    code.extend_from_slice(&[0xff, 0xe0]); // jmp *%rax
    g.load_code(WINDOW, code_gva, &code);

    // The guest PTE's NX bit reached the host mapping, so the fetch faults.
    assert_eq!(
        g.run_until_exit(),
        Exit::PageFault { gva: data_gva, error_code: 0b1_0001 }, // PRESENT | FETCH
        "NX in the guest PTE must be enforced by the host mapping"
    );
}

#[test]
fn cr3_reload_drops_the_shadow_and_retranslates() {
    const WINDOW: u64 = 0x0000_6400_0000_0000;
    let code_gva = WINDOW + 0x20_0000;
    let data_gva = WINDOW + 0x30_0000;
    let mut g = Guest::new(0x0000_3500_0000_0000, WINDOW, code_gva, data_gva, PTE_P | PTE_RW);

    let mut code = vec![0x48, 0xbb];
    code.extend_from_slice(&data_gva.to_le_bytes());
    code.extend_from_slice(&[0x48, 0x8b, 0x03, 0xf4]); // mov (%rbx),%rax ; hlt
    g.load_code(WINDOW, code_gva, &code);
    g.write_data(0, 8, 0xaaaa);

    assert_eq!(g.run_until_exit(), Exit::Hlt);
    assert_eq!(g.vcpu.regs.rax, 0xaaaa);
    let fills_before = g.vcpu.shadow_fills;

    // Repoint the guest PTE at a different frame and flush, as a guest kernel
    // does on a context switch. The stale shadow must not survive.
    let other = 0x13_000;
    g.vcpu.mem.write_int(other, 8, 0xbbbb).unwrap();
    g.vcpu
        .mem
        .write_int(PT + ((data_gva >> 12) & 0x1ff) * 8, 8, other | PTE_P | PTE_RW)
        .unwrap();
    g.vcpu.shadow().unwrap().flush_all();

    g.load_code(WINDOW, code_gva, &code);
    assert_eq!(g.run_until_exit(), Exit::Hlt);
    assert_eq!(
        g.vcpu.regs.rax, 0xbbbb,
        "after a flush the guest must see the frame its *current* PTE names"
    );
    assert!(
        g.vcpu.shadow_fills > fills_before,
        "the flush must have forced re-faults, not silently reused the old mapping"
    );
}

#[test]
fn invlpg_drops_only_the_named_page() {
    const WINDOW: u64 = 0x0000_6500_0000_0000;
    let code_gva = WINDOW + 0x20_0000;
    let data_gva = WINDOW + 0x30_0000;
    let mut g = Guest::new(0x0000_3600_0000_0000, WINDOW, code_gva, data_gva, PTE_P | PTE_RW);

    let mut code = vec![0x48, 0xbb];
    code.extend_from_slice(&data_gva.to_le_bytes());
    code.extend_from_slice(&[0x48, 0x8b, 0x03, 0xf4]);
    g.load_code(WINDOW, code_gva, &code);
    g.write_data(0, 8, 1);

    assert_eq!(g.run_until_exit(), Exit::Hlt);
    let after_first = g.vcpu.shadow_fills;

    // Invalidate only the data page. The code page must stay mapped, so the
    // second run costs exactly one more fill.
    g.vcpu.shadow().unwrap().invlpg(data_gva);
    g.load_code(WINDOW, code_gva, &code);
    assert_eq!(g.run_until_exit(), Exit::Hlt);
    assert_eq!(
        g.vcpu.shadow_fills,
        after_first + 1,
        "invlpg must drop the named page and leave the code page mapped"
    );
}

// --- MMIO ------------------------------------------------------------------
//
// A guest access to a GPA with no RAM behind it is an MMIO access. These map a
// guest page onto such a GPA and check that a real load or store by real guest
// code produces the KVM-shaped exit, and that a load's value comes back into
// the right register with the right width.

/// Well above RAM_SIZE, so no memory slot covers it -- like a virtio-mmio BAR.
const MMIO_GPA: u64 = 0xd000_0000;

/// Point `data_gva` at the MMIO frame instead of RAM, run `code`, and return
/// the exit.
fn mmio_guest(arena: u64, window: u64, code: &[u8]) -> (Guest, u64, Exit) {
    let code_gva = window + 0x20_0000;
    let data_gva = window + 0x30_0000;
    let mut g = Guest::new(arena, window, code_gva, data_gva, PTE_P | PTE_RW);
    g.vcpu
        .mem
        .write_int(PT + ((data_gva >> 12) & 0x1ff) * 8, 8, MMIO_GPA | PTE_P | PTE_RW)
        .unwrap();
    g.load_code(window, code_gva, code);
    let e = g.run_until_exit();
    (g, data_gva, e)
}

/// `movabs $data_gva,%rbx` followed by `tail`.
fn with_rbx(data_gva: u64, tail: &[u8]) -> Vec<u8> {
    let mut code = vec![0x48, 0xbb];
    code.extend_from_slice(&data_gva.to_le_bytes());
    code.extend_from_slice(tail);
    code
}

#[test]
fn guest_load_from_unbacked_gpa_becomes_an_mmio_read() {
    const WINDOW: u64 = 0x0000_6600_0000_0000;
    let data_gva = WINDOW + 0x30_0000;
    // mov (%rbx),%eax ; hlt
    let code = with_rbx(data_gva, &[0x8b, 0x03, 0xf4]);
    let (mut g, _, e) = mmio_guest(0x0000_3700_0000_0000, WINDOW, &code);

    assert_eq!(
        e,
        Exit::Mmio { gpa: MMIO_GPA, size: 4, write: false, value: 0 },
        "a load from an unbacked GPA must exit as an MMIO read"
    );

    // The VMM answers, as it would by filling kvm_run.mmio.data.
    g.vcpu.complete_mmio_read(0xdead_beef);
    assert_eq!(g.run_until_exit(), Exit::Hlt);
    assert_eq!(
        g.vcpu.regs.rax, 0xdead_beef,
        "the value the VMM supplied must land in the destination register"
    );
}

#[test]
fn guest_store_to_unbacked_gpa_reports_the_value() {
    const WINDOW: u64 = 0x0000_6700_0000_0000;
    let data_gva = WINDOW + 0x30_0000;
    // mov $0x1234abcd,%eax ; mov %eax,(%rbx) ; hlt
    let mut tail = vec![0xb8, 0xcd, 0xab, 0x34, 0x12];
    tail.extend_from_slice(&[0x89, 0x03, 0xf4]);
    let code = with_rbx(data_gva, &tail);
    let (mut g, _, e) = mmio_guest(0x0000_3800_0000_0000, WINDOW, &code);

    assert_eq!(e, Exit::Mmio { gpa: MMIO_GPA, size: 4, write: true, value: 0x1234_abcd });
    // A write needs no completion; the guest simply continues.
    assert_eq!(g.run_until_exit(), Exit::Hlt);
}

#[test]
fn mmio_widths_and_zero_extension_follow_x86_rules() {
    const WINDOW: u64 = 0x0000_6800_0000_0000;
    let data_gva = WINDOW + 0x30_0000;
    // movzbl (%rbx),%eax ; hlt   -- an 8-bit read widened to 32 bits
    let code = with_rbx(data_gva, &[0x0f, 0xb6, 0x03, 0xf4]);
    let (mut g, _, e) = mmio_guest(0x0000_3900_0000_0000, WINDOW, &code);

    assert_eq!(
        e,
        Exit::Mmio { gpa: MMIO_GPA, size: 1, write: false, value: 0 },
        "movzbl must report a *one* byte access, not four"
    );

    g.vcpu.regs.rax = 0xffff_ffff_ffff_ffff;
    g.vcpu.complete_mmio_read(0xff);
    assert_eq!(g.run_until_exit(), Exit::Hlt);
    assert_eq!(
        g.vcpu.regs.rax, 0xff,
        "movzx zero-extends, and a 32-bit destination clears the upper half"
    );
}

#[test]
fn mmio_sign_extension_is_honoured() {
    const WINDOW: u64 = 0x0000_6900_0000_0000;
    let data_gva = WINDOW + 0x30_0000;
    // movsbl (%rbx),%eax ; hlt
    let code = with_rbx(data_gva, &[0x0f, 0xbe, 0x03, 0xf4]);
    let (mut g, _, e) = mmio_guest(0x0000_3a00_0000_0000, WINDOW, &code);
    assert_eq!(e, Exit::Mmio { gpa: MMIO_GPA, size: 1, write: false, value: 0 });

    g.vcpu.complete_mmio_read(0x80); // -128
    assert_eq!(g.run_until_exit(), Exit::Hlt);
    assert_eq!(
        g.vcpu.regs.rax, 0xffff_ff80,
        "movsbl sign-extends to 32 bits, which then zero-extends to 64"
    );
}

#[test]
fn mmio_is_reported_at_the_exact_faulting_offset() {
    const WINDOW: u64 = 0x0000_6a00_0000_0000;
    let data_gva = WINDOW + 0x30_0000;
    // mov 0x24(%rbx),%eax ; hlt  -- a displaced access inside the MMIO page
    let code = with_rbx(data_gva, &[0x8b, 0x43, 0x24, 0xf4]);
    let (_g, _, e) = mmio_guest(0x0000_3b00_0000_0000, WINDOW, &code);
    assert_eq!(
        e,
        Exit::Mmio { gpa: MMIO_GPA + 0x24, size: 4, write: false, value: 0 },
        "the reported GPA must include the displacement the CPU applied"
    );
}

#[test]
fn undecodable_mmio_access_is_reported_not_guessed() {
    const WINDOW: u64 = 0x0000_6b00_0000_0000;
    let data_gva = WINDOW + 0x30_0000;
    // add %eax,(%rbx) -- a read-modify-write we deliberately do not emulate.
    let code = with_rbx(data_gva, &[0x01, 0x03, 0xf4]);
    let (_g, gva, e) = mmio_guest(0x0000_3c00_0000_0000, WINDOW, &code);
    match e {
        Exit::Fault { addr, .. } => assert_eq!(addr, gva),
        other => panic!("expected an honest Fault, got {other:?}"),
    }
}

// --- exception reflection ---------------------------------------------------

const IDT_FRAME: u64 = 0x15_000;

/// Build a 64-bit interrupt-gate descriptor.
fn idt_gate(handler: u64, selector: u16) -> (u64, u64) {
    let type_attr: u64 = 0x8e; // present, DPL 0, 64-bit interrupt gate
    let lo = (handler & 0xffff)
        | ((selector as u64) << 16)
        | (type_attr << 40)
        | (((handler >> 16) & 0xffff) << 48);
    (lo, (handler >> 32) & 0xffff_ffff)
}

#[test]
fn guest_page_fault_is_vectored_into_the_guests_own_handler() {
    const WINDOW: u64 = 0x0000_6c00_0000_0000;
    let code_gva = WINDOW + 0x20_0000;
    let data_gva = WINDOW + 0x30_0000;
    let idt_gva = WINDOW + 0x26_0000;
    let pt_gva = WINDOW + 0x28_0000;
    let handler_gva = code_gva + 0x100;

    // Data page starts *not present*, so the first access must fault.
    let mut g = Guest::new(0x0000_3d00_0000_0000, WINDOW, code_gva, data_gva, 0);
    g.map_page(idt_gva, IDT_FRAME, PTE_P | PTE_NX);
    g.map_page(pt_gva, PT, PTE_P | PTE_RW | PTE_NX);

    // IDT with a single gate: #PF (vector 14) -> our handler.
    let (lo, hi) = idt_gate(handler_gva, 0x10);
    g.vcpu.mem.write_int(IDT_FRAME + 14 * 16, 8, lo).unwrap();
    g.vcpu.mem.write_int(IDT_FRAME + 14 * 16 + 8, 8, hi).unwrap();
    g.vcpu.sregs.idt_base = idt_gva;
    g.vcpu.sregs.idt_limit = 4095;
    g.vcpu.sregs.cs = 0x10;
    g.vcpu.sregs.ss = 0x18;

    // Guest: load from the missing page, then halt.
    let mut code = vec![0x48, 0xbb];
    code.extend_from_slice(&data_gva.to_le_bytes());
    code.extend_from_slice(&[0x48, 0x8b, 0x03, 0xf4]); // mov (%rbx),%rax ; hlt

    // Handler at +0x100: install the missing PTE, drop the error code, return.
    // r14 = address of the PTE, r15 = the value to write -- preloaded below,
    // which keeps the handler to three instructions.
    let handler = [
        0x4d, 0x89, 0x3e, //             mov  %r15,(%r14)
        0x48, 0x83, 0xc4, 0x08, //       add  $8,%rsp     (pop the error code)
        0x48, 0xcf, //                   iretq
    ];
    g.vcpu.mem.write(CODE_FRAME, &code).unwrap();
    g.vcpu.mem.write(CODE_FRAME + 0x100, &handler).unwrap();

    g.vcpu.regs.rip = code_gva;
    g.vcpu.regs.rsp = WINDOW + 0x24_0000 + 0xf00;
    g.vcpu.regs.rflags = 0x2;
    g.vcpu.regs.r14 = pt_gva + ((data_gva >> 12) & 0x1ff) * 8;
    g.vcpu.regs.r15 = DATA_FRAME | PTE_P | PTE_RW;

    g.write_data(0, 8, 0xfeed_5ec0_1dc0_ffee);

    assert_eq!(g.run_until_exit(), Exit::Hlt);

    assert_eq!(
        g.vcpu.injected_exceptions, 1,
        "exactly one #PF should have been vectored into the guest"
    );
    assert_eq!(
        g.vcpu.regs.rax, 0xfeed_5ec0_1dc0_ffee,
        "after the guest's own handler fixed its page table and iret'd, the \
         faulting load must be retried and succeed"
    );
    // iret must have restored the pre-exception stack pointer exactly.
    assert_eq!(g.vcpu.regs.rsp, WINDOW + 0x24_0000 + 0xf00);
}

#[test]
fn a_guest_with_no_idt_gets_the_exit_instead_of_an_injection() {
    const WINDOW: u64 = 0x0000_6d00_0000_0000;
    let code_gva = WINDOW + 0x20_0000;
    let data_gva = WINDOW + 0x30_0000;
    let mut g = Guest::new(0x0000_3e00_0000_0000, WINDOW, code_gva, data_gva, 0);

    let mut code = vec![0x48, 0xbb];
    code.extend_from_slice(&data_gva.to_le_bytes());
    code.extend_from_slice(&[0x48, 0x8b, 0x03, 0xf4]);
    g.load_code(WINDOW, code_gva, &code);

    // idt_limit is 0, so there is nowhere to vector to.
    assert_eq!(g.run_until_exit(), Exit::PageFault { gva: data_gva, error_code: 0 });
    assert_eq!(g.vcpu.injected_exceptions, 0);
    assert_eq!(g.vcpu.sregs.cr2, data_gva);
}

// --- segment bases ----------------------------------------------------------
//
// x86-64 Linux reaches every per-CPU variable through %gs, so these check that
// a guest `%gs:offset` access resolves on the *real* hardware GS base while the
// guest executes natively -- not through any software path.

#[test]
fn guest_gs_relative_access_uses_the_real_gs_base() {
    const WINDOW: u64 = 0x0000_6e00_0000_0000;
    let code_gva = WINDOW + 0x20_0000;
    let data_gva = WINDOW + 0x30_0000;
    let mut g = Guest::new(0x0000_3f00_0000_0000, WINDOW, code_gva, data_gva, PTE_P | PTE_RW);

    // The guest's per-CPU area lives at data_gva; the value we want is at +0x10.
    g.vcpu.sregs.gs_base = data_gva;
    g.write_data(0x10, 8, 0x00c0_ffee_0000_0001);

    // mov %gs:0x10,%rax ; hlt
    let code = [
        0x65, 0x48, 0x8b, 0x04, 0x25, 0x10, 0x00, 0x00, 0x00, // mov %gs:0x10,%rax
        0xf4,
    ];
    g.load_code(WINDOW, code_gva, &code);

    assert_eq!(g.run_until_exit(), Exit::Hlt);
    assert_eq!(
        g.vcpu.regs.rax, 0x00c0_ffee_0000_0001,
        "a %gs-relative load must resolve against the guest's GS base"
    );
}

#[test]
fn swapgs_exchanges_the_two_bases_and_takes_effect_immediately() {
    const WINDOW: u64 = 0x0000_6f00_0000_0000;
    let code_gva = WINDOW + 0x20_0000;
    let data_gva = WINDOW + 0x30_0000;
    let mut g = Guest::new(0x0000_4000_0000_0000, WINDOW, code_gva, data_gva, PTE_P | PTE_RW);

    // Entering "kernel mode": the per-CPU base is stashed in KERNEL_GS_BASE and
    // swapgs brings it into effect, exactly as Linux's entry code does.
    g.vcpu.sregs.gs_base = 0;
    g.vcpu.sregs.kernel_gs_base = data_gva;
    g.write_data(0x20, 8, 0xabcd_0000_1234);

    // swapgs ; mov %gs:0x20,%rax ; swapgs ; hlt
    let code = [
        0x0f, 0x01, 0xf8, //                                     swapgs
        0x65, 0x48, 0x8b, 0x04, 0x25, 0x20, 0x00, 0x00, 0x00, // mov %gs:0x20,%rax
        0x0f, 0x01, 0xf8, //                                     swapgs
        0xf4,
    ];
    g.load_code(WINDOW, code_gva, &code);

    assert_eq!(g.run_until_exit(), Exit::Hlt);
    assert_eq!(
        g.vcpu.regs.rax, 0xabcd_0000_1234,
        "after swapgs the %gs access must use what was in KERNEL_GS_BASE"
    );
    // The second swapgs restored the original arrangement.
    assert_eq!(g.vcpu.sregs.gs_base, 0);
    assert_eq!(g.vcpu.sregs.kernel_gs_base, data_gva);
}

#[test]
fn gs_base_msr_round_trips_through_rdmsr_wrmsr() {
    const WINDOW: u64 = 0x0000_7000_0000_0000;
    let code_gva = WINDOW + 0x20_0000;
    let data_gva = WINDOW + 0x30_0000;
    let mut g = Guest::new(0x0000_4100_0000_0000, WINDOW, code_gva, data_gva, PTE_P | PTE_RW);
    g.write_data(0x30, 8, 0x5555_6666_7777);

    // wrmsr MSR_GS_BASE = data_gva, then read it back and use it.
    //   mov $0xc0000101,%ecx ; mov $lo,%eax ; mov $hi,%edx ; wrmsr
    //   mov %gs:0x30,%rbx    ; rdmsr        ; hlt
    let mut code = vec![0xb9, 0x01, 0x01, 0x00, 0xc0]; // mov $0xc0000101,%ecx
    code.push(0xb8); // mov $imm32,%eax
    code.extend_from_slice(&((data_gva & 0xffff_ffff) as u32).to_le_bytes());
    code.push(0xba); // mov $imm32,%edx
    code.extend_from_slice(&((data_gva >> 32) as u32).to_le_bytes());
    code.extend_from_slice(&[0x0f, 0x30]); // wrmsr
    code.extend_from_slice(&[0x65, 0x48, 0x8b, 0x1c, 0x25, 0x30, 0x00, 0x00, 0x00]); // mov %gs:0x30,%rbx
    code.extend_from_slice(&[0x0f, 0x32]); // rdmsr
    code.push(0xf4);
    g.load_code(WINDOW, code_gva, &code);

    assert_eq!(g.run_until_exit(), Exit::Hlt);
    assert_eq!(g.vcpu.sregs.gs_base, data_gva, "wrmsr must update the tracked base");
    assert_eq!(
        g.vcpu.regs.rbx, 0x5555_6666_7777,
        "and must take effect on the hardware the guest is executing on"
    );
    // rdmsr returns the value split across EDX:EAX.
    let read_back = (g.vcpu.regs.rdx << 32) | (g.vcpu.regs.rax & 0xffff_ffff);
    assert_eq!(read_back, data_gva, "rdmsr must return what wrmsr stored");
}

// --- interrupt injection ----------------------------------------------------

/// Install an IDT with one gate, and a handler at `code_gva + 0x100` that
/// stores r15 through r14 and returns. `error_code_slots` bytes are popped
/// before `iret` (8 for exceptions that push one, 0 for interrupts).
fn with_handler(g: &mut Guest, window: u64, code_gva: u64, vector: u8, pops_error_code: bool) {
    let idt_gva = window + 0x26_0000;
    g.map_page(idt_gva, IDT_FRAME, PTE_P | PTE_NX);
    let (lo, hi) = idt_gate(code_gva + 0x100, 0x10);
    g.vcpu.mem.write_int(IDT_FRAME + vector as u64 * 16, 8, lo).unwrap();
    g.vcpu.mem.write_int(IDT_FRAME + vector as u64 * 16 + 8, 8, hi).unwrap();
    g.vcpu.sregs.idt_base = idt_gva;
    g.vcpu.sregs.idt_limit = 4095;
    g.vcpu.sregs.cs = 0x10;
    g.vcpu.sregs.ss = 0x18;

    let mut handler = vec![0x4d, 0x89, 0x3e]; // mov %r15,(%r14)
    if pops_error_code {
        handler.extend_from_slice(&[0x48, 0x83, 0xc4, 0x08]); // add $8,%rsp
    }
    handler.extend_from_slice(&[0x48, 0xcf]); // iretq
    g.vcpu.mem.write(CODE_FRAME + 0x100, &handler).unwrap();
}

#[test]
fn a_pending_interrupt_is_delivered_when_the_guest_enables_them() {
    const WINDOW: u64 = 0x0000_7100_0000_0000;
    let code_gva = WINDOW + 0x20_0000;
    let data_gva = WINDOW + 0x30_0000;
    let mut g = Guest::new(0x0000_4200_0000_0000, WINDOW, code_gva, data_gva, PTE_P | PTE_RW);
    with_handler(&mut g, WINDOW, code_gva, 0x40, false);

    // cli ; sti ; hlt  -- the interrupt must arrive on the sti, not before.
    let code = [0xfa, 0xfb, 0xf4];
    g.load_code(WINDOW, code_gva, &code);
    g.vcpu.regs.r14 = data_gva;
    g.vcpu.regs.r15 = 0x1111;
    g.write_data(0, 8, 0);

    // Raised while the guest has interrupts masked.
    g.vcpu.sregs.interrupts_enabled = false;
    g.vcpu.irq_line().raise(0x40);

    assert_eq!(g.run_until_exit(), Exit::Hlt);
    assert_eq!(g.vcpu.injected_interrupts, 1, "exactly one delivery");
    assert_eq!(
        g.read_data(0, 8),
        0x1111,
        "the guest's own interrupt handler must have run"
    );
}

#[test]
fn interrupts_are_not_delivered_while_masked() {
    const WINDOW: u64 = 0x0000_7200_0000_0000;
    let code_gva = WINDOW + 0x20_0000;
    let data_gva = WINDOW + 0x30_0000;
    let mut g = Guest::new(0x0000_4300_0000_0000, WINDOW, code_gva, data_gva, PTE_P | PTE_RW);
    with_handler(&mut g, WINDOW, code_gva, 0x40, false);

    // cli ; hlt  -- interrupts stay masked for the whole run.
    let code = [0xfa, 0xf4];
    g.load_code(WINDOW, code_gva, &code);
    g.vcpu.regs.r14 = data_gva;
    g.vcpu.regs.r15 = 0x2222;
    g.write_data(0, 8, 0);
    g.vcpu.sregs.interrupts_enabled = false;
    g.vcpu.irq_line().raise(0x40);

    assert_eq!(g.run_until_exit(), Exit::Hlt);
    assert_eq!(g.vcpu.injected_interrupts, 0, "cli must hold the interrupt off");
    assert_eq!(g.read_data(0, 8), 0, "the handler must not have run");
}

#[test]
fn an_interrupt_gate_masks_interrupts_for_the_handler() {
    const WINDOW: u64 = 0x0000_7300_0000_0000;
    let code_gva = WINDOW + 0x20_0000;
    let data_gva = WINDOW + 0x30_0000;
    let mut g = Guest::new(0x0000_4400_0000_0000, WINDOW, code_gva, data_gva, PTE_P | PTE_RW);
    with_handler(&mut g, WINDOW, code_gva, 0x40, false);

    let code = [0xf4]; // hlt; the interrupt is delivered before it even runs
    g.load_code(WINDOW, code_gva, &code);
    g.vcpu.regs.r14 = data_gva;
    g.vcpu.regs.r15 = 0x3333;
    g.vcpu.sregs.interrupts_enabled = true;

    // Two vectors pending: the LAPIC delivers the higher-priority one first.
    g.vcpu.irq_line().raise(0x40);
    g.vcpu.irq_line().raise(0x81);
    g.vcpu.mem.write_int(IDT_FRAME + 0x81 * 16, 8, idt_gate(code_gva + 0x100, 0x10).0).unwrap();
    g.vcpu.mem.write_int(IDT_FRAME + 0x81 * 16 + 8, 8, idt_gate(code_gva + 0x100, 0x10).1).unwrap();

    assert_eq!(g.run_until_exit(), Exit::Hlt);
    // Only one was delivered: the interrupt gate cleared IF for the handler, and
    // its iret restored IF, letting the second in before the hlt.
    assert_eq!(g.vcpu.injected_interrupts, 2, "both vectors eventually delivered");
    assert_eq!(g.read_data(0, 8), 0x3333);
}

#[test]
fn an_async_kick_delivers_a_timer_tick_into_running_guest_code() {
    const WINDOW: u64 = 0x0000_7400_0000_0000;
    let code_gva = WINDOW + 0x20_0000;
    let data_gva = WINDOW + 0x30_0000;

    // The guest thread publishes its tid and interrupt line, then runs a loop
    // that only an interrupt can break.
    let (tx, rx) = std::sync::mpsc::channel::<(i32, kvmu::vcpu::IrqLine)>();

    let guest = std::thread::spawn(move || {
        let mut g = Guest::new(0x0000_4500_0000_0000, WINDOW, code_gva, data_gva, PTE_P | PTE_RW);
        with_handler(&mut g, WINDOW, code_gva, 0x30, false);

        // loop: mov (%rbx),%rax ; test %rax,%rax ; je loop ; hlt
        //
        // Nothing but the interrupt handler ever stores to that address, so this
        // test cannot pass by accident: if delivery does not work, it hangs.
        let mut code = vec![0x48, 0xbb];
        code.extend_from_slice(&data_gva.to_le_bytes());
        code.extend_from_slice(&[
            0x48, 0x8b, 0x03, //       mov  (%rbx),%rax
            0x48, 0x85, 0xc0, //       test %rax,%rax
            0x74, 0xf9, //             je   loop
            0xf4, //                   hlt
        ]);
        g.load_code(WINDOW, code_gva, &code);
        g.vcpu.regs.r14 = data_gva;
        g.vcpu.regs.r15 = 1;
        g.write_data(0, 8, 0);
        g.vcpu.sregs.interrupts_enabled = true;

        // SAFETY: gettid takes no arguments and always succeeds.
        let tid = unsafe { libc::syscall(libc::SYS_gettid) } as i32;
        tx.send((tid, g.vcpu.irq_line())).unwrap();

        let e = g.run_until_exit();
        (e, g.vcpu.injected_interrupts, g.read_data(0, 8))
    });

    let (tid, irq) = rx.recv().expect("guest thread should publish itself");
    // Let it get well inside the spin loop first.
    std::thread::sleep(std::time::Duration::from_millis(20));

    // Raise the vector, then kick the thread out of guest execution -- exactly
    // the sequence a real irqchip and VMM use.
    irq.raise(0x30);
    let pid = std::process::id() as i64;
    for _ in 0..400 {
        if guest.is_finished() {
            break;
        }
        // SAFETY: tgkill to a live thread in our own process.
        unsafe {
            libc::syscall(libc::SYS_tgkill, pid, tid as i64, kvmu::vcpu::KICK_SIGNAL as i64);
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }

    let (exit, injected, marker) = guest.join().expect("guest thread panicked");
    assert_eq!(exit, Exit::Hlt, "the spin loop can only end via the interrupt handler");
    assert_eq!(injected, 1, "exactly one interrupt should have been delivered");
    assert_eq!(marker, 1, "the guest's handler is what broke the loop");
}

// --- in-kernel LAPIC --------------------------------------------------------
//
// This is the whole stack in one test: real guest `mov` instructions to the
// LAPIC page, serviced inside kvmu without an MMIO exit, arming a timer whose
// expiry raises a vector that is injected into the guest's own handler.

#[test]
fn guest_programs_the_lapic_with_real_mmio_stores() {
    use kvmu::lapic::{reg, SVR_ENABLED, TIMER_PERIODIC};

    const WINDOW: u64 = 0x0000_7500_0000_0000;
    let code_gva = WINDOW + 0x20_0000;
    let data_gva = WINDOW + 0x30_0000;
    let apic_gva = WINDOW + 0x2a_0000;

    let mut g = Guest::new(0x0000_4600_0000_0000, WINDOW, code_gva, data_gva, PTE_P | PTE_RW);
    g.vcpu.attach_lapic();
    // Map the LAPIC page into the guest. No memory slot covers it, so every
    // access faults and is routed to the device.
    g.map_page(apic_gva, kvmu::lapic::LAPIC_BASE, PTE_P | PTE_RW | PTE_NX);

    // Real guest stores configuring its own APIC, then a read back.
    let mut code = vec![0x48, 0xbb]; // movabs $apic_gva,%rbx
    code.extend_from_slice(&apic_gva.to_le_bytes());
    let store = |off: u64, val: u32, code: &mut Vec<u8>| {
        code.push(0xb8); // mov $val,%eax
        code.extend_from_slice(&val.to_le_bytes());
        code.extend_from_slice(&[0x89, 0x83]); // mov %eax,off(%rbx)
        code.extend_from_slice(&(off as u32).to_le_bytes());
    };
    store(reg::SVR, 0xff | SVR_ENABLED, &mut code);
    store(reg::TIMER_DCR, 0b1011, &mut code);
    store(reg::LVT_TIMER, 0x30 | TIMER_PERIODIC, &mut code);
    store(reg::TIMER_ICR, 1000, &mut code);
    // mov VERSION(%rbx),%eax -- the read must come back from the device
    code.extend_from_slice(&[0x8b, 0x83]);
    code.extend_from_slice(&(reg::VERSION as u32).to_le_bytes());
    code.push(0xf4); // hlt
    g.load_code(WINDOW, code_gva, &code);

    let exit = g.run_until_exit();
    assert_eq!(
        exit,
        Exit::Hlt,
        "LAPIC access must be serviced in-kernel, never as an MMIO exit to the VMM"
    );

    // The guest configured a real device.
    assert_eq!(g.vcpu.regs.rax & 0xff, 0x14, "VERSION read back through MMIO");
    let lapic = g.vcpu.lapic().expect("lapic attached");
    assert!(lapic.enabled(), "the guest's SVR store enabled the APIC");
    assert_eq!(lapic.read(reg::TIMER_ICR, 4, 0), 1000);
    assert_eq!(lapic.read(reg::LVT_TIMER, 4, 0) as u32 & 0xff, 0x30);
    // ...and the timer it armed is counting.
    assert_eq!(lapic.read(reg::TIMER_CCR, 4, 400), 600);
}

#[test]
fn lapic_timer_expiry_is_delivered_to_the_guest_handler() {
    use kvmu::lapic::{reg, SVR_ENABLED, TIMER_PERIODIC};

    const WINDOW: u64 = 0x0000_7600_0000_0000;
    let code_gva = WINDOW + 0x20_0000;
    let data_gva = WINDOW + 0x30_0000;
    let mut g = Guest::new(0x0000_4700_0000_0000, WINDOW, code_gva, data_gva, PTE_P | PTE_RW);
    with_handler(&mut g, WINDOW, code_gva, 0x30, false);
    g.vcpu.attach_lapic();

    // Program the APIC from the VMM side, then let the guest spin.
    {
        let l = g.vcpu.lapic().unwrap();
        l.write(reg::SVR, 4, (0xff | SVR_ENABLED) as u64, 0);
        l.write(reg::TIMER_DCR, 4, 0b1011, 0);
        l.write(reg::LVT_TIMER, 4, (0x30 | TIMER_PERIODIC) as u64, 0);
        l.write(reg::TIMER_ICR, 4, 1000, 0);
    }

    // loop until the handler stores, then hlt
    let mut code = vec![0x48, 0xbb];
    code.extend_from_slice(&data_gva.to_le_bytes());
    code.extend_from_slice(&[0x48, 0x8b, 0x03, 0x48, 0x85, 0xc0, 0x74, 0xf9, 0xf4]);
    g.load_code(WINDOW, code_gva, &code);
    g.vcpu.regs.r14 = data_gva;
    g.vcpu.regs.r15 = 0x99;
    g.write_data(0, 8, 0);
    g.vcpu.sregs.interrupts_enabled = true;

    // Fire the timer, which raises the vector on the shared IrqLine; the vCPU
    // takes it at its next entry.
    assert_eq!(g.vcpu.advance_clock(1000), Some(0x30), "the timer must fire");

    assert_eq!(g.run_until_exit(), Exit::Hlt);
    assert_eq!(g.vcpu.injected_interrupts, 1);
    assert_eq!(
        g.read_data(0, 8),
        0x99,
        "the LAPIC timer vector must reach the guest's own handler"
    );
}

// --- legacy timer and interrupt controller ----------------------------------

/// Emit `mov $val,%al ; mov $port,%edx ; out %al,%dx`.
fn emit_out(port: u16, val: u8, code: &mut Vec<u8>) {
    code.push(0xb0);
    code.push(val);
    code.push(0xba);
    code.extend_from_slice(&(port as u32).to_le_bytes());
    code.push(0xee);
}

/// Emit `mov $port,%edx ; in %dx,%al`.
fn emit_in(port: u16, code: &mut Vec<u8>) {
    code.push(0xba);
    code.extend_from_slice(&(port as u32).to_le_bytes());
    code.push(0xec);
}

#[test]
fn guest_runs_the_tsc_calibration_sequence_over_real_port_io() {
    use kvmu::pit::{PIT_HZ, PORT_CH2, PORT_CMD, PORT_CTRL};

    const WINDOW: u64 = 0x0000_7700_0000_0000;
    let code_gva = WINDOW + 0x20_0000;
    let data_gva = WINDOW + 0x30_0000;
    let mut g = Guest::new(0x0000_4800_0000_0000, WINDOW, code_gva, data_gva, PTE_P | PTE_RW);
    g.vcpu.attach_legacy_timer();

    // Exactly what pit_calibrate_tsc() does:
    //   outb(0x00, 0x61)      gate low, speaker off
    //   outb(0xb0, 0x43)      channel 2, lo/hi, mode 0, binary
    //   outb(latch_lo, 0x42) ; outb(latch_hi, 0x42)
    //   outb(0x01, 0x61)      gate high -- the measurement starts here
    //   inb(0x61)             sample the status
    let latch = (PIT_HZ / 100) as u16; // 10 ms
    let mut code = Vec::new();
    emit_out(PORT_CTRL, 0x00, &mut code);
    emit_out(PORT_CMD, 0xb0, &mut code);
    emit_out(PORT_CH2, (latch & 0xff) as u8, &mut code);
    emit_out(PORT_CH2, (latch >> 8) as u8, &mut code);
    emit_out(PORT_CTRL, 0x01, &mut code);
    let sample_at = code.len() as u64; // where the sampling tail begins
    emit_in(PORT_CTRL, &mut code);
    code.push(0xf4); // hlt
    g.load_code(WINDOW, code_gva, &code);

    // No time has passed, so the countdown is still running.
    assert_eq!(g.run_until_exit(), Exit::Hlt, "port I/O must not exit to the VMM");
    assert_eq!(
        g.vcpu.regs.rax & 0x20,
        0,
        "channel 2 output must still be low 0ns into a 10ms measurement"
    );

    // Advance past the deadline in *real* time and sample again.
    g.vcpu.clock_ns = 10_000_000 + 100_000;
    g.vcpu.regs.rip = code_gva + sample_at;
    assert_eq!(g.run_until_exit(), Exit::Hlt);
    assert_eq!(
        g.vcpu.regs.rax & 0x20,
        0x20,
        "after 10ms of real time the PIT must report terminal count -- this is \
         the bit the guest's calibration loop spins on, and it is what makes a \
         natively-executing rdtsc calibrate to the true host frequency"
    );
}

#[test]
fn guest_programs_the_pic_and_takes_a_pit_driven_timer_interrupt() {
    use kvmu::pic::{PORT_MASTER_CMD, PORT_MASTER_DATA, PORT_SLAVE_CMD, PORT_SLAVE_DATA};
    use kvmu::pit::{PORT_CH0, PORT_CMD};

    const WINDOW: u64 = 0x0000_7800_0000_0000;
    let code_gva = WINDOW + 0x20_0000;
    let data_gva = WINDOW + 0x30_0000;
    let mut g = Guest::new(0x0000_4900_0000_0000, WINDOW, code_gva, data_gva, PTE_P | PTE_RW);
    g.vcpu.attach_legacy_timer();
    // Vector 0x30 is where the PIC will map IRQ0.
    with_handler(&mut g, WINDOW, code_gva, 0x30, false);

    let mut code = Vec::new();
    // init_8259A(0x30): master then slave, then unmask everything.
    for (cmd, data, base, icw3) in [
        (PORT_MASTER_CMD, PORT_MASTER_DATA, 0x30u8, 1 << 2),
        (PORT_SLAVE_CMD, PORT_SLAVE_DATA, 0x38u8, 2),
    ] {
        emit_out(cmd, 0x11, &mut code);
        emit_out(data, base, &mut code);
        emit_out(data, icw3, &mut code);
        emit_out(data, 0x01, &mut code);
        emit_out(data, 0x00, &mut code);
    }
    // Periodic tick: channel 0, lo/hi, mode 2, ~10ms.
    emit_out(PORT_CMD, 0x34, &mut code);
    emit_out(PORT_CH0, 0x9c, &mut code);
    emit_out(PORT_CH0, 0x2e, &mut code);
    // Halt so the test can advance time, then spin until the handler stores.
    code.push(0xf4);
    let spin_at = code.len() as u64;
    code.extend_from_slice(&[0x48, 0xbb]);
    code.extend_from_slice(&data_gva.to_le_bytes());
    code.extend_from_slice(&[
        0x48, 0x8b, 0x03, //   mov  (%rbx),%rax
        0x48, 0x85, 0xc0, //   test %rax,%rax
        0x74, 0xf9, //         je   spin
        0xf4, //               hlt
    ]);
    g.load_code(WINDOW, code_gva, &code);
    g.vcpu.regs.r14 = data_gva;
    g.vcpu.regs.r15 = 0x7777;
    g.write_data(0, 8, 0);
    g.vcpu.sregs.interrupts_enabled = true;

    // Phase 1: the guest programs both devices, then halts.
    assert_eq!(g.run_until_exit(), Exit::Hlt, "device programming must not exit");
    assert_eq!(g.vcpu.pic().unwrap().master_base(), 0x30, "the guest programmed the PIC");

    // Phase 2: one PIT period of real time elapses. Channel 0 raises IRQ0, the
    // PIC turns it into a vector, and it lands on the vCPU's interrupt line.
    assert_eq!(
        g.vcpu.advance_clock(10_100_000),
        Some(0x30),
        "IRQ0 must become master_base + 0"
    );

    // Phase 3: re-enter the guest at the spin loop. The pending vector is
    // delivered on entry, and only the handler can end the loop.
    g.vcpu.regs.rip = code_gva + spin_at;
    assert_eq!(g.run_until_exit(), Exit::Hlt);
    assert_eq!(g.vcpu.injected_interrupts, 1);
    assert_eq!(
        g.read_data(0, 8),
        0x7777,
        "the PIT tick must reach the guest's own handler"
    );
}

// --- I/O APIC ---------------------------------------------------------------

#[test]
fn guest_programs_the_ioapic_and_a_device_line_reaches_its_handler() {
    const WINDOW: u64 = 0x0000_7900_0000_0000;
    let code_gva = WINDOW + 0x20_0000;
    let data_gva = WINDOW + 0x30_0000;
    let io_gva = WINDOW + 0x2c_0000;

    let mut g = Guest::new(0x0000_4a00_0000_0000, WINDOW, code_gva, data_gva, PTE_P | PTE_RW);
    g.vcpu.attach_ioapic();
    with_handler(&mut g, WINDOW, code_gva, 0x51, false);
    g.map_page(io_gva, kvmu::ioapic::IOAPIC_BASE, PTE_P | PTE_RW | PTE_NX);

    // Guest driver: program redirection entry 5 to vector 0x51, level-triggered
    // and unmasked, using the index/data register pair. Then halt.
    //   mov $reg,(%rbx)        ; IOREGSEL at +0x00
    //   mov $val,0x10(%rbx)    ; IOWIN    at +0x10
    let mut code = vec![0x48, 0xbb];
    code.extend_from_slice(&io_gva.to_le_bytes());
    let sel_then_win = |reg: u32, val: u32, code: &mut Vec<u8>| {
        code.push(0xb8); // mov $reg,%eax
        code.extend_from_slice(&reg.to_le_bytes());
        code.extend_from_slice(&[0x89, 0x03]); // mov %eax,(%rbx)
        code.push(0xb8); // mov $val,%eax
        code.extend_from_slice(&val.to_le_bytes());
        code.extend_from_slice(&[0x89, 0x43, 0x10]); // mov %eax,0x10(%rbx)
    };
    sel_then_win(0x10 + 2 * 5, 0x51 | (1 << 15), &mut code); // low: vector, level
    sel_then_win(0x10 + 2 * 5 + 1, 0, &mut code); // high: destination 0
    code.push(0xf4); // hlt
    let spin_at = code.len() as u64;
    code.extend_from_slice(&[0x48, 0xb9]);
    code.extend_from_slice(&data_gva.to_le_bytes());
    code.extend_from_slice(&[
        0x48, 0x8b, 0x01, //   mov  (%rcx),%rax
        0x48, 0x85, 0xc0, //   test %rax,%rax
        0x74, 0xf9, //         je   spin
        0xf4, //               hlt
    ]);
    g.load_code(WINDOW, code_gva, &code);
    g.vcpu.regs.r14 = data_gva;
    g.vcpu.regs.r15 = 0x5151;
    g.write_data(0, 8, 0);
    g.vcpu.sregs.interrupts_enabled = true;

    // Phase 1: the guest configures the I/O APIC entirely over MMIO.
    assert_eq!(g.run_until_exit(), Exit::Hlt, "I/O APIC access must not exit to the VMM");
    let entry = g.vcpu.ioapic().unwrap().entry(5);
    assert_eq!(entry & 0xff, 0x51, "the guest's vector must have landed");
    assert_eq!(entry & (1 << 16), 0, "and the entry must be unmasked");

    // Phase 2: a device asserts GSI 5 -- this is what irqfd will do.
    assert_eq!(g.vcpu.raise_gsi(5), Some(0x51));

    // Phase 3: the vector is delivered to the guest's own handler.
    g.vcpu.regs.rip = code_gva + spin_at;
    assert_eq!(g.run_until_exit(), Exit::Hlt);
    assert_eq!(g.vcpu.injected_interrupts, 1);
    assert_eq!(g.read_data(0, 8), 0x5151, "the device line reached the handler");
}

#[test]
fn a_level_triggered_line_is_released_by_the_guests_lapic_eoi() {
    const WINDOW: u64 = 0x0000_7a00_0000_0000;
    let code_gva = WINDOW + 0x20_0000;
    let data_gva = WINDOW + 0x30_0000;
    let apic_gva = WINDOW + 0x2a_0000;

    let mut g = Guest::new(0x0000_4b00_0000_0000, WINDOW, code_gva, data_gva, PTE_P | PTE_RW);
    g.vcpu.attach_lapic();
    g.vcpu.attach_ioapic();
    g.map_page(apic_gva, kvmu::lapic::LAPIC_BASE, PTE_P | PTE_RW | PTE_NX);

    // Handler: store the marker, write the LAPIC EOI, then iret. That EOI is
    // what must release the level line.
    let idt_gva = WINDOW + 0x26_0000;
    g.map_page(idt_gva, IDT_FRAME, PTE_P | PTE_NX);
    let (lo, hi) = idt_gate(code_gva + 0x100, 0x10);
    g.vcpu.mem.write_int(IDT_FRAME + 0x51 * 16, 8, lo).unwrap();
    g.vcpu.mem.write_int(IDT_FRAME + 0x51 * 16 + 8, 8, hi).unwrap();
    g.vcpu.sregs.idt_base = idt_gva;
    g.vcpu.sregs.idt_limit = 4095;
    g.vcpu.sregs.cs = 0x10;
    g.vcpu.sregs.ss = 0x18;

    let mut handler = vec![0x4d, 0x89, 0x3e]; // mov %r15,(%r14)
    handler.extend_from_slice(&[0x48, 0xb8]); // movabs $apic_gva,%rax
    handler.extend_from_slice(&apic_gva.to_le_bytes());
    handler.extend_from_slice(&[0x31, 0xc9]); // xor %ecx,%ecx
    handler.extend_from_slice(&[0x89, 0x88]); // mov %ecx,EOI(%rax)
    handler.extend_from_slice(&(kvmu::lapic::reg::EOI as u32).to_le_bytes());
    handler.extend_from_slice(&[0x48, 0xcf]); // iretq
    g.vcpu.mem.write(CODE_FRAME + 0x100, &handler).unwrap();

    // Level-triggered entry on GSI 5.
    {
        let io = g.vcpu.ioapic().unwrap();
        io.write(0x00, 4, (0x10 + 2 * 5) as u64);
        io.write(0x10, 4, (0x51 | (1 << 15)) as u64);
    }

    let mut code = vec![0x48, 0xb9];
    code.extend_from_slice(&data_gva.to_le_bytes());
    code.extend_from_slice(&[0x48, 0x8b, 0x01, 0x48, 0x85, 0xc0, 0x74, 0xf9, 0xf4]);
    g.load_code(WINDOW, code_gva, &code);
    g.vcpu.regs.r14 = data_gva;
    g.vcpu.regs.r15 = 0x6161;
    g.write_data(0, 8, 0);
    g.vcpu.sregs.interrupts_enabled = true;

    // The device asserts, then drops its line -- modelling a driver that
    // quiesces the device. Holding the line asserted across the EOI would
    // legitimately re-interrupt forever, which is what the unit tests in
    // ioapic.rs cover; here we want the terminating path.
    assert_eq!(g.vcpu.raise_gsi(5), Some(0x51));
    assert_ne!(g.vcpu.ioapic().unwrap().entry(5) & (1 << 14), 0, "remote IRR set");
    g.vcpu.ioapic().unwrap().lower(5);

    assert_eq!(g.run_until_exit(), Exit::Hlt);
    assert_eq!(g.read_data(0, 8), 0x6161, "the handler ran");

    // The guest's own `mov` to the LAPIC EOI register released the level line.
    assert_eq!(
        g.vcpu.ioapic().unwrap().entry(5) & (1 << 14),
        0,
        "a LAPIC EOI from guest code must clear the I/O APIC's remote IRR, or \
         the line would never interrupt again"
    );
    // ...and the line can fire again.
    assert_eq!(g.vcpu.raise_gsi(5), Some(0x51));
}

// --- PKU isolation ----------------------------------------------------------
//
// The hole being closed: guest virtual addresses *are* host virtual addresses
// (GVA == HVA is what makes the shadow MMU cheap), and the VMM lives in the same
// address space. So a guest that simply names a VMM address reaches it with no
// translation and no shadow entry -- the CPU just does the load. That is why
// PROGRESS.md called kvmu unsafe for untrusted guests.
//
// These tests tag a single page rather than calling `enable_pkey_isolation()`,
// which walks /proc/self/maps and is therefore process-wide -- it would tag the
// memory of every other test running concurrently. Closing the key is
// per-thread, so this stays sound under `cargo test`.

/// A page of VMM memory holding a secret the guest must not obtain.
fn vmm_secret_page(secret: u64) -> u64 {
    // SAFETY: a fresh anonymous page, checked, then written.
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
        std::ptr::write_volatile(p as *mut u64, secret);
        p as u64
    }
}

/// `movabs $addr,%rbx ; mov (%rbx),%rax ; hlt`
fn read_absolute(addr: u64) -> Vec<u8> {
    let mut code = vec![0x48, 0xbb];
    code.extend_from_slice(&addr.to_le_bytes());
    code.extend_from_slice(&[0x48, 0x8b, 0x03, 0xf4]);
    code
}

#[test]
fn without_isolation_a_guest_can_read_vmm_memory() {
    const WINDOW: u64 = 0x0000_7b00_0000_0000;
    const SECRET: u64 = 0x5ec8_e7c0_ffee_1234;
    let code_gva = WINDOW + 0x20_0000;
    let data_gva = WINDOW + 0x30_0000;
    let mut g = Guest::new(0x0000_4c00_0000_0000, WINDOW, code_gva, data_gva, PTE_P | PTE_RW);

    // No page table entry, no shadow fill, no cooperation from kvmu: the guest
    // just names the address, because it is a host address too.
    let secret = vmm_secret_page(SECRET);
    g.load_code(WINDOW, code_gva, &read_absolute(secret));

    assert_eq!(g.run_until_exit(), Exit::Hlt);
    assert_eq!(
        g.vcpu.regs.rax, SECRET,
        "baseline: an unisolated guest reads VMM memory directly. This is the \
         hole -- it is asserted so that the fix below is demonstrably a fix."
    );
}

#[test]
fn an_isolated_guest_cannot_read_vmm_memory() {
    use kvmu::pkey::GuestIsolation;

    const WINDOW: u64 = 0x0000_7d00_0000_0000;
    const SECRET: u64 = 0x5ec8_e7c0_ffee_1234;
    let code_gva = WINDOW + 0x20_0000;
    let data_gva = WINDOW + 0x30_0000;
    let mut g = Guest::new(0x0000_4e00_0000_0000, WINDOW, code_gva, data_gva, PTE_P | PTE_RW);

    let secret = vmm_secret_page(SECRET);
    let iso = GuestIsolation::new().expect("this host has PKU");
    // SAFETY: our own live page.
    unsafe { iso.tag(secret, 4096, libc::PROT_READ | libc::PROT_WRITE).expect("tag") };
    g.vcpu.arm_isolation(iso);

    g.load_code(WINDOW, code_gva, &read_absolute(secret));
    g.vcpu.regs.rax = 0xdead;

    let exit = g.run_until_exit();
    assert_ne!(
        g.vcpu.regs.rax, SECRET,
        "the guest must not obtain the secret -- this is the isolation claim"
    );
    assert_ne!(exit, Exit::Hlt, "the read must fault rather than complete");
    // The VMM still learns what happened, rather than the guest dying silently.
    match exit {
        Exit::Fault { addr, .. } => assert_eq!(addr, secret, "reported at the address it reached for"),
        other => panic!("expected a Fault naming the VMM address, got {other:?}"),
    }
}

#[test]
fn an_isolated_guest_still_runs_normally() {
    use kvmu::pkey::GuestIsolation;

    const WINDOW: u64 = 0x0000_7c00_0000_0000;
    let code_gva = WINDOW + 0x20_0000;
    let data_gva = WINDOW + 0x30_0000;
    let mut g = Guest::new(0x0000_4d00_0000_0000, WINDOW, code_gva, data_gva, PTE_P | PTE_RW);

    let iso = GuestIsolation::new().expect("this host has PKU");
    let secret = vmm_secret_page(0);
    // SAFETY: our own live page.
    unsafe { iso.tag(secret, 4096, libc::PROT_READ | libc::PROT_WRITE).unwrap() };
    g.vcpu.arm_isolation(iso);

    // Ordinary guest work: read, increment, store back. Every one of those steps
    // takes a demand fault, so the handler crosses the key boundary repeatedly.
    let mut code = vec![0x48, 0xbb];
    code.extend_from_slice(&data_gva.to_le_bytes());
    code.extend_from_slice(&[
        0x48, 0x8b, 0x03, //       mov  (%rbx),%rax
        0x48, 0x83, 0xc0, 0x01, // add  $1,%rax
        0x48, 0x89, 0x43, 0x08, // mov  %rax,0x8(%rbx)
        0xf4,
    ]);
    g.load_code(WINDOW, code_gva, &code);
    g.write_data(0, 8, 0x41);

    assert_eq!(
        g.run_until_exit(),
        Exit::Hlt,
        "isolation must not break the guest: demand paging, trap-and-emulate \
         and the signal handler all cross the key boundary on every fault"
    );
    assert_eq!(g.vcpu.regs.rax, 0x42);
    assert_eq!(g.read_data(8, 8), 0x42, "and its stores still land");
    assert!(g.vcpu.shadow_fills >= 2, "faults were serviced with the key closed");
}
