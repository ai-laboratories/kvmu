//! Firecracker's own boot sequence, executed against kvmu.
//!
//! The order and the call surface here are not invented: Firecracker v1.13.1's
//! source was read and its `kvm-ioctls` usage enumerated. This walks the same
//! path `Vmm::new()` takes -- capability gate, VM, TSS, irqchip, PIT, memory,
//! vCPU, registers, run loop -- and then actually executes guest code through
//! it.

use kvmu::kvm::{
    KvmError,
    cap, Kvm, MemoryRegion, VcpuExit, VmLayout, KVM_API_VERSION, KVM_PIT_SPEAKER_DUMMY,
    KVM_TSS_ADDRESS,
};

const RAM_SIZE: u64 = 8 << 20;

/// Ordinary private anonymous guest RAM, as an unmodified VMM allocates.
fn vmm_guest_memory(size: usize) -> u64 {
    // SAFETY: a fresh private anonymous mapping, checked before use.
    unsafe {
        let p = libc::mmap(
            std::ptr::null_mut(),
            size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        assert!(p != libc::MAP_FAILED, "guest RAM");
        p as u64
    }
}

/// Everything up to and including `create_vcpu`, in Firecracker's order.
///
/// `slot` gives each test its own host-address-space window: cargo runs tests
/// concurrently in one process, whereas the default layout assumes one VM per
/// process (a 16TB shadow window, as a real boot needs).
fn firecracker_setup(slot: u64) -> (kvmu::kvm::VcpuFd, u64) {
    let kvm = Kvm::new().expect("open kvm");

    // Firecracker aborts unless the API version matches exactly...
    assert_eq!(kvm.get_api_version(), KVM_API_VERSION);
    // ...and unless every one of its 14 required capabilities is present.
    for c in cap::REQUIRED {
        assert!(kvm.check_extension_raw(c as u64) > 0, "cap {c:#x}");
    }

    let vm = kvm
        .create_vm_with_layout(VmLayout {
            arena_base: 0x0000_2000_0000_0000 + slot * 0x100_0000_0000,
            arena_len: 1 << 20,
            shadow_base: 0x0000_3000_0000_0000 + slot * 0x100_0000_0000,
            shadow_len: 1 << 30,
            // These tests drive the guest in ring 0 only, so the split never
            // matters; keep the whole window on the kernel side of it.
            user_va_start: 0,
            user_va_end: 0,
        })
        .expect("create vm");
    vm.set_tss_address(KVM_TSS_ADDRESS as usize).expect("set tss");
    vm.create_irq_chip().expect("irqchip");
    // The speaker-dummy flag is what stops port 0x61 exiting to userspace.
    vm.create_pit2(KVM_PIT_SPEAKER_DUMMY).expect("pit2");

    let hva = vmm_guest_memory(RAM_SIZE as usize);
    // SAFETY: `hva` is a live mapping of RAM_SIZE bytes.
    unsafe {
        vm.set_user_memory_region(MemoryRegion {
            slot: 0,
            flags: 0,
            guest_phys_addr: 0,
            memory_size: RAM_SIZE,
            userspace_addr: hva,
        })
    }
    .expect("register guest memory");

    let vcpu = vm.create_vcpu(0).expect("create vcpu");
    (vcpu, hva)
}

#[test]
fn the_full_setup_sequence_succeeds() {
    let (mut vcpu, _hva) = firecracker_setup(0);
    // The vCPU came up with the irqchip and PIT attached, because the VM was
    // told to create them before the vCPU existed -- which is the ordering
    // Firecracker requires on x86_64.
    assert!(vcpu.vcpu().lapic().is_some(), "KVM_CREATE_IRQCHIP must give a LAPIC");
    assert!(vcpu.vcpu().ioapic().is_some(), "and an I/O APIC");
    assert!(vcpu.vcpu().pit().is_some(), "KVM_CREATE_PIT2 must give a PIT");
    assert!(vcpu.vcpu().pic().is_some(), "and the 8259 pair");
}

/// Build guest page tables in guest RAM and point the vCPU at `code_gva`.
///
/// Mirrors what Firecracker does before entering a kernel: long mode with paging
/// already on, so the vCPU starts in exactly the state the guest expects.
struct Layout {
    code_gva: u64,
    data_gva: u64,
    stack_gva: u64,
}

const PML4: u64 = 0x1000;
const PDPT: u64 = 0x2000;
const PD: u64 = 0x3000;
const PT: u64 = 0x4000;
const CODE_FRAME: u64 = 0x10_000;
const DATA_FRAME: u64 = 0x11_000;
const STACK_FRAME: u64 = 0x12_000;

const PTE_P: u64 = 1;
const PTE_RW: u64 = 2;
const PTE_US: u64 = 4;
const PTE_NX: u64 = 1 << 63;

fn prepare(vcpu: &mut kvmu::kvm::VcpuFd, code: &[u8]) -> Layout {
    // The shadow window base is where guest virtual addresses must live.
    let base = vcpu.vcpu().shadow().expect("shadow attached").base();
    let l = Layout {
        code_gva: base + 0x20_0000,
        data_gva: base + 0x30_0000,
        stack_gva: base + 0x24_0000,
    };

    let v = vcpu.vcpu();
    let link = PTE_P | PTE_RW | PTE_US;
    for gva in [l.code_gva, l.data_gva, l.stack_gva] {
        v.mem.write_int(PML4 + ((gva >> 39) & 0x1ff) * 8, 8, PDPT | link).unwrap();
        v.mem.write_int(PDPT + ((gva >> 30) & 0x1ff) * 8, 8, PD | link).unwrap();
        v.mem.write_int(PD + ((gva >> 21) & 0x1ff) * 8, 8, PT | link).unwrap();
    }
    v.mem.write_int(PT + ((l.code_gva >> 12) & 0x1ff) * 8, 8, CODE_FRAME | PTE_P).unwrap();
    v.mem.write_int(PT + ((l.data_gva >> 12) & 0x1ff) * 8, 8, DATA_FRAME | PTE_P | PTE_RW).unwrap();
    v.mem
        .write_int(PT + ((l.stack_gva >> 12) & 0x1ff) * 8, 8, STACK_FRAME | PTE_P | PTE_RW | PTE_NX)
        .unwrap();
    v.mem.write(CODE_FRAME, code).unwrap();

    // KVM_SET_SREGS equivalent: long mode, paging on, WP and NXE set.
    v.sregs.cr0 = 0x8001_0001;
    v.sregs.cr3 = PML4;
    v.sregs.efer = 0x0000_0d01;
    v.sregs.cs = 0x10;
    v.sregs.ss = 0x18;
    // KVM_SET_REGS equivalent.
    v.regs.rip = l.code_gva;
    v.regs.rsp = l.stack_gva + 0xf00;
    v.regs.rflags = 0x2;
    l
}

#[test]
fn guest_code_runs_and_port_io_arrives_as_the_vmm_expects() {
    let (mut vcpu, _hva) = firecracker_setup(1);

    // mov $0x3f8,%dx ; mov $'K',%al ; out %al,%dx ; hlt
    //
    // 0x3f8 is the serial port, which is a real device exit rather than
    // something the in-kernel irqchip claims.
    let code = [0xba, 0xf8, 0x03, 0x00, 0x00, 0xb0, b'K', 0xee, 0xf4];
    prepare(&mut vcpu, &code);

    match vcpu.run().expect("run") {
        VcpuExit::IoOut(port, data) => {
            assert_eq!(port, 0x3f8, "the VMM must see the serial port");
            assert_eq!(data[0], b'K');
        }
        other => panic!("expected IoOut, got {other:?}"),
    }
}

#[test]
fn an_in_kernel_device_never_reaches_the_vmm() {
    let (mut vcpu, _hva) = firecracker_setup(2);

    // Program the PIT and then write port 0x61, which KVM_PIT_SPEAKER_DUMMY
    // exists precisely to keep out of userspace. Then touch the serial port so
    // the test has something to observe.
    let mut code = Vec::new();
    let out = |port: u16, val: u8, c: &mut Vec<u8>| {
        c.push(0xb0);
        c.push(val);
        c.push(0xba);
        c.extend_from_slice(&(port as u32).to_le_bytes());
        c.push(0xee);
    };
    out(0x43, 0xb0, &mut code); // PIT command
    out(0x42, 0x00, &mut code);
    out(0x42, 0x10, &mut code);
    out(0x61, 0x01, &mut code); // speaker/gate -- must NOT exit
    out(0x20, 0x11, &mut code); // PIC ICW1 -- must NOT exit
    out(0x3f8, b'X', &mut code); // serial -- must exit
    code.push(0xf4);
    prepare(&mut vcpu, &code);

    match vcpu.run().expect("run") {
        VcpuExit::IoOut(port, data) => {
            assert_eq!(
                port, 0x3f8,
                "the first exit must be the serial port; every PIT and PIC \
                 access before it is handled in-kernel"
            );
            assert_eq!(data[0], b'X');
        }
        other => panic!("expected IoOut, got {other:?}"),
    }
}

#[test]
fn mmio_to_an_unbacked_address_reaches_the_vmm() {
    let (mut vcpu, _hva) = firecracker_setup(3);

    // Point the data page at a virtio-mmio-like GPA with no memory slot.
    let base = vcpu.vcpu().shadow().unwrap().base();
    let data_gva = base + 0x30_0000;
    let mut code = vec![0x48, 0xbb];
    code.extend_from_slice(&data_gva.to_le_bytes());
    code.extend_from_slice(&[0x8b, 0x03, 0xf4]); // mov (%rbx),%eax ; hlt
    prepare(&mut vcpu, &code);
    vcpu.vcpu()
        .mem
        .write_int(PT + ((data_gva >> 12) & 0x1ff) * 8, 8, 0xd000_0000 | PTE_P | PTE_RW)
        .unwrap();

    match vcpu.run().expect("run") {
        VcpuExit::MmioRead(addr, data) => {
            assert_eq!(addr, 0xd000_0000);
            assert_eq!(data.len(), 4, "a 32-bit load");
            // The VMM answers by writing the slice, as it does with kvm_run.
            data.copy_from_slice(&0x1234_abcdu32.to_le_bytes());
        }
        other => panic!("expected MmioRead, got {other:?}"),
    }
    vcpu.complete_io();

    // The guest resumes with the value the VMM supplied, then hits its `hlt`
    // and parks -- which reports EAGAIN, not an exit.
    assert!(vcpu.run().is_err(), "the trailing hlt parks the vCPU");
    assert_eq!(
        vcpu.vcpu().regs.rax & 0xffff_ffff,
        0x1234_abcd,
        "the VMM's MMIO answer must reach the guest register"
    );
}

#[test]
fn hlt_parks_the_vcpu_instead_of_becoming_an_exit() {
    let (mut vcpu, _hva) = firecracker_setup(5);

    // A bare `hlt`. Real KVM parks the vCPU; Firecracker treats a Hlt exit as a
    // fatal error, so this must never surface as one.
    prepare(&mut vcpu, &[0xf4]);
    vcpu.vcpu().sregs.interrupts_enabled = true;

    // A parked vCPU reports EAGAIN rather than any exit at all. Real KVM blocks
    // inside KVM_RUN and never hands the VMM an exit for an idle vCPU; EAGAIN is
    // what Firecracker already maps to "handled, call me again", whereas *every*
    // exit variant -- `Hlt` and `Unknown` alike -- is fatal to it.
    let err = vcpu.run().expect_err("a parked vCPU must not produce an exit");
    match err {
        KvmError::Io(ref e) => assert_eq!(e.raw_os_error(), Some(11), "EAGAIN"),
        other => panic!("expected EAGAIN, got {other:?}"),
    }
    assert!(vcpu.is_halted(), "the vCPU should be parked");

    // Parked means parked: running again does not spin the guest forward.
    assert!(vcpu.run().is_err());
    assert!(vcpu.is_halted());
}

#[test]
fn a_parked_vcpu_wakes_on_an_interrupt() {
    let (mut vcpu, _hva) = firecracker_setup(6);

    // hlt, then a store the interrupt handler's return lands after.
    let base = vcpu.vcpu().shadow().unwrap().base();
    let code_gva = base + 0x20_0000;
    let data_gva = base + 0x30_0000;
    let code = [0xf4, 0x48, 0xc7, 0x03, 0x2a, 0x00, 0x00, 0x00, 0xf4]; // hlt; movq $42,(%rbx); hlt
    prepare(&mut vcpu, &code);

    // An IDT whose only gate is vector 0x30, pointing at a bare `iretq`.
    let idt_gva = base + 0x26_0000;
    let handler = code_gva + 0x100;
    {
        let v = vcpu.vcpu();
        v.mem.write_int(PT + ((idt_gva >> 12) & 0x1ff) * 8, 8, 0x15_000 | PTE_P | PTE_NX).unwrap();
        let type_attr: u64 = 0x8e;
        let lo = (handler & 0xffff) | (0x10u64 << 16) | (type_attr << 40)
            | (((handler >> 16) & 0xffff) << 48);
        v.mem.write_int(0x15_000 + 0x30 * 16, 8, lo).unwrap();
        v.mem.write_int(0x15_000 + 0x30 * 16 + 8, 8, (handler >> 32) & 0xffff_ffff).unwrap();
        v.mem.write(CODE_FRAME + 0x100, &[0x48, 0xcf]).unwrap(); // iretq
        v.sregs.idt_base = idt_gva;
        v.sregs.idt_limit = 4095;
        v.sregs.interrupts_enabled = true;
        v.regs.rbx = data_gva;
    }

    // The guest halts, and parks with nothing to deliver.
    assert!(vcpu.run().is_err(), "parked vCPU reports EAGAIN");
    assert!(vcpu.is_halted());

    // A device raises an interrupt. That is what un-parks the vCPU. The guest
    // runs on and parks again on its second `hlt`, so this too ends in EAGAIN --
    // the store below is what proves it got there.
    vcpu.irq_line().raise(0x30);
    let _ = vcpu.run();

    // The store is the proof: the guest could only reach it by waking, taking
    // the interrupt, returning from its handler and running past the first hlt.
    // It then parks again on the second hlt, which is correct.
    assert_eq!(
        vcpu.vcpu().mem.read_int(DATA_FRAME, 8).unwrap(),
        42,
        "an interrupt must wake a parked vCPU and let it run on past its hlt"
    );
}

/// An armed `ioeventfd` must retire a matching write *inside* kvmu -- the whole
/// point of the mechanism is that virtio's queue-notify becomes an eventfd
/// wakeup instead of a round trip out to the VMM and back.
#[test]
fn an_armed_ioeventfd_retires_a_write_without_exiting() {
    let (mut vcpu, _hva) = firecracker_setup(7);

    // SAFETY: a plain non-blocking eventfd.
    let efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK) };
    assert!(efd >= 0, "eventfd");
    vcpu.vm().register_ioevent(efd, 0xd000_0000, None, false).expect("register");

    // movabs $data_gva,%rbx ; mov $0xabcd,%eax ; mov %eax,(%rbx) ; hlt
    let base = vcpu.vcpu().shadow().unwrap().base();
    let data_gva = base + 0x30_0000;
    let mut code = vec![0x48, 0xbb];
    code.extend_from_slice(&data_gva.to_le_bytes());
    code.extend_from_slice(&[0xb8, 0xcd, 0xab, 0x00, 0x00]); // mov $0xabcd,%eax
    code.extend_from_slice(&[0x89, 0x03, 0xf4]); //             mov %eax,(%rbx) ; hlt
    prepare(&mut vcpu, &code);
    vcpu.vcpu()
        .mem
        .write_int(PT + ((data_gva >> 12) & 0x1ff) * 8, 8, 0xd000_0000 | PTE_P | PTE_RW)
        .unwrap();

    // No MmioWrite reaches the VMM: the guest runs straight on into its `hlt`
    // and parks, which reports EAGAIN.
    assert!(vcpu.run().is_err(), "the write must not surface as an exit");
    assert!(vcpu.is_halted(), "the guest should have run on to its hlt");

    // ...and the device thread was woken.
    let mut buf: u64 = 0;
    // SAFETY: reading the 8-byte counter an eventfd provides.
    let n = unsafe { libc::read(efd, &mut buf as *mut u64 as *mut libc::c_void, 8) };
    assert_eq!(n, 8, "eventfd should have been signalled");
    assert_eq!(buf, 1, "exactly one notification");
    // SAFETY: our own fd.
    unsafe { libc::close(efd) };
}

/// A datamatch that does not match must *not* be swallowed -- `datamatch: 0` is
/// a real value (virtio queue 0), which is why the registry stores an `Option`
/// rather than using 0 as a sentinel.
#[test]
fn an_ioeventfd_with_a_different_datamatch_still_exits() {
    let (mut vcpu, _hva) = firecracker_setup(8);

    // SAFETY: a plain non-blocking eventfd.
    let efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK) };
    vcpu.vm().register_ioevent(efd, 0xd000_0000, Some(0x1234), false).expect("register");

    let base = vcpu.vcpu().shadow().unwrap().base();
    let data_gva = base + 0x30_0000;
    let mut code = vec![0x48, 0xbb];
    code.extend_from_slice(&data_gva.to_le_bytes());
    code.extend_from_slice(&[0xb8, 0xcd, 0xab, 0x00, 0x00]); // mov $0xabcd,%eax
    code.extend_from_slice(&[0x89, 0x03, 0xf4]);
    prepare(&mut vcpu, &code);
    vcpu.vcpu()
        .mem
        .write_int(PT + ((data_gva >> 12) & 0x1ff) * 8, 8, 0xd000_0000 | PTE_P | PTE_RW)
        .unwrap();

    match vcpu.run().expect("run") {
        VcpuExit::MmioWrite(addr, _) => assert_eq!(addr, 0xd000_0000),
        other => panic!("expected MmioWrite, got {other:?}"),
    }
    // SAFETY: our own fd.
    unsafe { libc::close(efd) };
}
