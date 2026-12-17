#![forbid(unsafe_code)]

//! Deterministic zero-heap `#![no_std]` x86-64 (`VMX` non-root / Ring-0) processor core with:
//! - 4KB page-granular Intel `EPT` (`Extended Page Tables`) W^X hardware isolation
//! - Locked Intel `VT-d` IOMMU Second-Level Page Table (`SLPT`) DMA aperture enforcement
//! - Branchless constant-time execution trace logger (`CtTraceLog`) recording every `RIP`,
//!   branch direction, and memory address for hardware side-channel invariance verification.
//!
//! [`X86_64Core`] is 100% `#![no_std]` and zero-heap. [`X86_64Emulator`] provides an ergonomic
//! host wrapper backed by 320 KiB DRAM under `std` / `test`.

#[cfg(any(feature = "std", test))]
extern crate std;

use crate::decode::{Cond, Instruction, MAX_INSN_LEN, decode, reg};
use crate::kernel::{
    DMA_DOORBELL_OFFSET, GUEST_ARENA_BASE, GUEST_ARENA_SIZE, GUEST_CODE_BASE, GUEST_CODE_SIZE,
    STAGE0_VMX_MONITOR_BASE, UART_MMIO_BASE, UART_MMIO_SIZE, VTD_DMA_BASE, VTD_DMA_SIZE,
};

/// Architectural x86-64 4KB page size.
pub const EPT_PAGE_SIZE: u64 = 4096;

/// EPT leaf permission bit: Guest-Physical Read allowed.
pub const EPT_READ: u64 = 1 << 0;
/// EPT leaf permission bit: Guest-Physical Write allowed.
pub const EPT_WRITE: u64 = 1 << 1;
/// EPT leaf permission bit: Guest-Physical Execute allowed.
pub const EPT_EXEC: u64 = 1 << 2;
/// EPT memory type: Uncacheable (`UC`, for MMIO).
pub const EPT_MEM_UC: u64 = 0 << 3;
/// EPT memory type: Write-Back (`WB`, for normal RAM).
pub const EPT_MEM_WB: u64 = 6 << 3;
/// Stage-0 VMX hardware lock bit preventing EPT mutation until platform reset.
pub const EPT_LOCKED: u64 = 1 << 63;

/// VT-d SLPT permission bit: DMA Read allowed.
pub const VTD_READ: u64 = 1 << 0;
/// VT-d SLPT permission bit: DMA Write allowed.
pub const VTD_WRITE: u64 = 1 << 1;
/// VT-d hardware lock bit (`GCMD.TE` / locked context entry).
pub const VTD_LOCKED: u64 = 1 << 63;

/// Default static DRAM span rooted at `STAGE0_VMX_MONITOR_BASE` (`0x2000_0000`, 320 KiB).
pub const DEFAULT_RAM_SIZE: usize = 320 * 1024;

/// Fixed zero-heap 4KB EPT page-table entry capacity (`64 × 4KB = 256 KiB` mapped pages).
pub const MAX_EPT_PAGES: usize = 64;

/// Fixed zero-heap 4KB VT-d SLPT DMA page-table entry capacity (`16 × 4KB = 64 KiB`).
pub const MAX_VTD_PAGES: usize = 16;

/// Fixed zero-heap UART console TX capture capacity.
pub const CORE_UART_TX_CAP: usize = 256;

/// Fixed zero-heap constant-time trace ring capacity inside [`X86_64Core`].
pub const MAX_CT_TRACE_EVENTS: usize = 512;

/// Architectural x86-64 `RFLAGS` arithmetic condition flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RFlags {
    pub cf: bool,
    pub pf: bool,
    pub zf: bool,
    pub sf: bool,
    pub of: bool,
}

impl RFlags {
    #[inline]
    pub const fn eval(self, cond: Cond) -> bool {
        match cond {
            Cond::O => self.of,
            Cond::No => !self.of,
            Cond::B => self.cf,
            Cond::Ae => !self.cf,
            Cond::E => self.zf,
            Cond::Ne => !self.zf,
            Cond::Be => self.cf || self.zf,
            Cond::A => !self.cf && !self.zf,
            Cond::S => self.sf,
            Cond::Ns => !self.sf,
            Cond::P => self.pf,
            Cond::Np => !self.pf,
            Cond::L => self.sf != self.of,
            Cond::Ge => self.sf == self.of,
            Cond::Le => self.zf || (self.sf != self.of),
            Cond::G => !self.zf && (self.sf == self.of),
        }
    }

    #[inline]
    fn update_sub(&mut self, lhs: u64, rhs: u64) -> u64 {
        let (res, borrow) = lhs.overflowing_sub(rhs);
        let (_, signed_ovf) = (lhs as i64).overflowing_sub(rhs as i64);
        self.cf = borrow;
        self.zf = res == 0;
        self.sf = (res >> 63) != 0;
        self.of = signed_ovf;
        self.pf = (res as u8).count_ones() % 2 == 0;
        res
    }

    #[inline]
    fn update_add(&mut self, lhs: u64, rhs: u64) -> u64 {
        let (res, carry) = lhs.overflowing_add(rhs);
        let (_, signed_ovf) = (lhs as i64).overflowing_add(rhs as i64);
        self.cf = carry;
        self.zf = res == 0;
        self.sf = (res >> 63) != 0;
        self.of = signed_ovf;
        self.pf = (res as u8).count_ones() % 2 == 0;
        res
    }

    #[inline]
    fn update_logic(&mut self, res: u64) {
        self.cf = false;
        self.of = false;
        self.zf = res == 0;
        self.sf = (res >> 63) != 0;
        self.pf = (res as u8).count_ones() % 2 == 0;
    }
}

/// Single 4KB Extended Page Table (`EPT`) leaf entry mapping `gpa_page -> hpa_page`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EptPageEntry {
    pub gpa_page: u64,
    pub hpa_page: u64,
    pub perms: u64,
}

impl EptPageEntry {
    pub const fn empty() -> Self {
        Self {
            gpa_page: 0,
            hpa_page: 0,
            perms: 0,
        }
    }

    #[inline]
    pub const fn is_present(self) -> bool {
        (self.perms & (EPT_READ | EPT_WRITE | EPT_EXEC)) != 0
    }

    #[inline]
    pub const fn is_locked(self) -> bool {
        (self.perms & EPT_LOCKED) != 0
    }
}

/// Single 4KB Intel `VT-d` Second-Level Page Table (`SLPT`) DMA aperture entry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VtdPageEntry {
    pub iova_page: u64,
    pub hpa_page: u64,
    pub perms: u64,
}

impl VtdPageEntry {
    pub const fn empty() -> Self {
        Self {
            iova_page: 0,
            hpa_page: 0,
            perms: 0,
        }
    }

    #[inline]
    pub const fn allows_rw(self) -> bool {
        (self.perms & (VTD_READ | VTD_WRITE)) == (VTD_READ | VTD_WRITE)
    }

    #[inline]
    pub const fn is_locked(self) -> bool {
        (self.perms & VTD_LOCKED) != 0
    }
}

/// Architectural VMX mode modeled by [`X86_64Core`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmxMode {
    VmxRootRing0,
    VmxNonRootGuest,
}

/// Event kind captured by the constant-time side-channel trace logger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CtTraceKind {
    Fetch = 1,
    MemRead = 2,
    MemWrite = 3,
    BranchTaken = 4,
    BranchNotTaken = 5,
    Lfence = 6,
    Mfence = 7,
    VtdDma = 8,
}

/// Single deterministic constant-time execution observation (`RIP`, event kind, address/target).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CtTraceEvent {
    pub rip: u64,
    pub kind: CtTraceKind,
    pub addr_or_target: u64,
}

impl CtTraceEvent {
    const fn empty() -> Self {
        Self {
            rip: 0,
            kind: CtTraceKind::Fetch,
            addr_or_target: 0,
        }
    }
}

/// Zero-heap constant-time trace logger capturing control flow and memory addresses.
///
/// Two executions with distinct secret inputs satisfy constant-time leakage invariance iff
/// their recorded traces (`as_slice()`) and FNV-1a trace digests (`digest()`) are identical.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CtTraceLog {
    events: [CtTraceEvent; MAX_CT_TRACE_EVENTS],
    len: usize,
    total_events: u64,
    fnv1a_hash: u64,
}

impl CtTraceLog {
    pub const fn new() -> Self {
        Self {
            events: [CtTraceEvent::empty(); MAX_CT_TRACE_EVENTS],
            len: 0,
            total_events: 0,
            fnv1a_hash: 0xCBF2_9CE4_8422_2325,
        }
    }

    #[inline]
    pub fn record(&mut self, rip: u64, kind: CtTraceKind, addr_or_target: u64) {
        if self.len < MAX_CT_TRACE_EVENTS {
            self.events[self.len] = CtTraceEvent {
                rip,
                kind,
                addr_or_target,
            };
            self.len += 1;
        }
        self.total_events = self.total_events.wrapping_add(1);
        self.mix_u64(rip);
        self.mix_u64(kind as u64);
        self.mix_u64(addr_or_target);
    }

    #[inline]
    fn mix_u64(&mut self, v: u64) {
        let bytes = v.to_le_bytes();
        let mut i = 0;
        while i < 8 {
            self.fnv1a_hash ^= bytes[i] as u64;
            self.fnv1a_hash = self.fnv1a_hash.wrapping_mul(0x0000_0100_0000_01B3);
            i += 1;
        }
    }

    #[inline]
    pub fn as_slice(&self) -> &[CtTraceEvent] {
        &self.events[..self.len]
    }

    #[inline]
    pub const fn total_events(&self) -> u64 {
        self.total_events
    }

    #[inline]
    pub const fn digest(&self) -> u64 {
        self.fnv1a_hash
    }
}

impl Default for CtTraceLog {
    fn default() -> Self {
        Self::new()
    }
}

/// Hardware VM-Exit / fault causes modeled by [`X86_64Core`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmExitCause {
    EptViolationRead,
    EptViolationWrite,
    EptViolationExec,
    VtdDmaFault,
    IllegalInstruction,
    PrivilegedInstruction,
    TimingChannelDenied,
}

/// EPT memory access permission category.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EptAccess {
    Read,
    Write,
    Exec,
}

/// Reason execution halted during [`X86_64Core::run`] or [`X86_64Emulator::run`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HaltReason {
    /// Clean `VMCALL` guest exit to Stage-0 VMX Root (`RAX == syscall_id`).
    VmcallExit { syscall_id: u64, exit_code: u64 },
    /// Clean `HLT` guest exit (`RAX == syscall_id`).
    HltExit { syscall_id: u64, exit_code: u64 },
    /// Clean `RET` guest exit.
    RetExit { exit_code: u64 },
    /// Hardware VM-Exit / EPT violation / VT-d DMA fault / privileged trap.
    VmExit { cause: VmExitCause, rip: u64, fault_gpa: u64 },
    /// Execution reached the static WCET cycle budget before halting.
    CycleBudgetExceeded,
}

/// Zero-heap `#![no_std]` x86-64 (`EPT` 4KB + `VT-d` SLPT + Constant-Time Trace) processor core.
pub struct X86_64Core {
    /// General-purpose registers `RAX..=R15`.
    pub regs: [u64; 16],
    /// Instruction pointer `RIP`.
    pub rip: u64,
    /// Condition flags `RFLAGS`.
    pub rflags: RFlags,
    /// Current VMX operational mode.
    pub mode: VmxMode,
    /// Executed instruction cycle counter.
    pub cycles: u64,

    // VMX / EPT / VT-d hardware control state
    pub eptp: u64,
    pub ept_pages: [EptPageEntry; MAX_EPT_PAGES],
    pub ept_page_count: usize,
    pub ept_locked: bool,

    pub vtd_rtaddr: u64,
    pub vtd_pages: [VtdPageEntry; MAX_VTD_PAGES],
    pub vtd_page_count: usize,
    pub vtd_locked: bool,
    pub dma_transfers_completed: u64,
    pub last_dma_gpa: u64,
    pub last_dma_len: u64,

    // Constant-time branchless trace logger
    pub ct_trace: CtTraceLog,

    // Fixed zero-heap UART MMIO TX buffer
    uart_tx_buf: [u8; CORE_UART_TX_CAP],
    uart_tx_len: usize,
}

impl Default for X86_64Core {
    fn default() -> Self {
        Self::new()
    }
}

impl X86_64Core {
    pub const fn new() -> Self {
        Self {
            regs: [0; 16],
            rip: GUEST_CODE_BASE,
            rflags: RFlags {
                cf: false,
                pf: false,
                zf: false,
                sf: false,
                of: false,
            },
            mode: VmxMode::VmxRootRing0,
            cycles: 0,
            eptp: 0,
            ept_pages: [EptPageEntry::empty(); MAX_EPT_PAGES],
            ept_page_count: 0,
            ept_locked: false,
            vtd_rtaddr: 0,
            vtd_pages: [VtdPageEntry::empty(); MAX_VTD_PAGES],
            vtd_page_count: 0,
            vtd_locked: false,
            dma_transfers_completed: 0,
            last_dma_gpa: 0,
            last_dma_len: 0,
            ct_trace: CtTraceLog::new(),
            uart_tx_buf: [0; CORE_UART_TX_CAP],
            uart_tx_len: 0,
        }
    }

    pub fn uart_output(&self) -> &[u8] {
        &self.uart_tx_buf[..self.uart_tx_len]
    }

    pub fn clear_uart_output(&mut self) {
        self.uart_tx_len = 0;
    }

    /// Program and lock the 4KB-granular `EPT` page table and `VT-d` SLPT DMA aperture:
    /// - `STAGE0_VMX_MONITOR_BASE` (`0x2000_0000..0x2001_0000`): **0 EPT pages mapped** (VMX-Root only!)
    /// - `GUEST_CODE_BASE` (`0x2002_0000..0x2003_0000`): `16 × 4KB` pages (`R|X`, W^X locked)
    /// - `GUEST_ARENA_BASE` (`0x2003_0000..0x2004_0000`): `16 × 4KB` pages (`R|W`, `X=0`, W^X locked)
    /// - `UART_MMIO_BASE` (`0xFEE0_0000..0xFEE0_1000`): `1 × 4KB` page (`R|W`, `UC`, `X=0`, locked)
    /// - `VT-d SLPT` (`0x2003_8000..0x2004_0000`): `8 × 4KB` locked DMA-capable pages (`R|W`, `VTD_LOCKED`)
    pub fn configure_ept_and_vtd_firewall(&mut self) {
        if self.ept_locked && self.vtd_locked {
            return;
        }
        self.eptp = STAGE0_VMX_MONITOR_BASE + 0xD000;
        self.ept_pages = [EptPageEntry::empty(); MAX_EPT_PAGES];
        self.ept_page_count = 0;

        // 16 x 4KB pages for Guest Code (R | X, NO Write)
        let mut p = 0u64;
        while p < GUEST_CODE_SIZE {
            self.push_ept_4kb(
                GUEST_CODE_BASE + p,
                GUEST_CODE_BASE + p,
                EPT_READ | EPT_EXEC | EPT_MEM_WB | EPT_LOCKED,
            );
            p += EPT_PAGE_SIZE;
        }

        // 16 x 4KB pages for Guest Arena (R | W, NO Exec)
        let mut q = 0u64;
        while q < GUEST_ARENA_SIZE {
            self.push_ept_4kb(
                GUEST_ARENA_BASE + q,
                GUEST_ARENA_BASE + q,
                EPT_READ | EPT_WRITE | EPT_MEM_WB | EPT_LOCKED,
            );
            q += EPT_PAGE_SIZE;
        }

        // 1 x 4KB page for Authorized MMIO UART + DMA Doorbell (R | W, UC, NO Exec)
        let mut m = 0u64;
        while m < UART_MMIO_SIZE {
            self.push_ept_4kb(
                UART_MMIO_BASE + m,
                UART_MMIO_BASE + m,
                EPT_READ | EPT_WRITE | EPT_MEM_UC | EPT_LOCKED,
            );
            m += EPT_PAGE_SIZE;
        }
        self.ept_locked = true;

        // 8 x 4KB locked VT-d SLPT pages covering [VTD_DMA_BASE, VTD_DMA_BASE + VTD_DMA_SIZE)
        self.vtd_rtaddr = STAGE0_VMX_MONITOR_BASE + 0xE000;
        self.vtd_pages = [VtdPageEntry::empty(); MAX_VTD_PAGES];
        self.vtd_page_count = 0;
        let mut d = 0u64;
        while d < VTD_DMA_SIZE {
            self.push_vtd_4kb(
                VTD_DMA_BASE + d,
                VTD_DMA_BASE + d,
                VTD_READ | VTD_WRITE | VTD_LOCKED,
            );
            d += EPT_PAGE_SIZE;
        }
        self.vtd_locked = true;
    }

    /// Attempt to overwrite `EPTP` or `VT-d RTADDR`; ignored once hardware-locked.
    pub fn try_set_eptp(&mut self, new_eptp: u64) {
        if !self.ept_locked {
            self.eptp = new_eptp;
        }
    }

    pub fn try_set_vtd_rtaddr(&mut self, new_rtaddr: u64) {
        if !self.vtd_locked {
            self.vtd_rtaddr = new_rtaddr;
        }
    }

    fn push_ept_4kb(&mut self, gpa_page: u64, hpa_page: u64, perms: u64) {
        if self.ept_page_count < MAX_EPT_PAGES {
            self.ept_pages[self.ept_page_count] = EptPageEntry {
                gpa_page: gpa_page & !(EPT_PAGE_SIZE - 1),
                hpa_page: hpa_page & !(EPT_PAGE_SIZE - 1),
                perms,
            };
            self.ept_page_count += 1;
        }
    }

    fn push_vtd_4kb(&mut self, iova_page: u64, hpa_page: u64, perms: u64) {
        if self.vtd_page_count < MAX_VTD_PAGES {
            self.vtd_pages[self.vtd_page_count] = VtdPageEntry {
                iova_page: iova_page & !(EPT_PAGE_SIZE - 1),
                hpa_page: hpa_page & !(EPT_PAGE_SIZE - 1),
                perms,
            };
            self.vtd_page_count += 1;
        }
    }

    /// Translate a single Guest-Physical byte address via the 4KB `EPT` page table.
    pub fn translate_ept_byte(&self, gpa: u64, access: EptAccess) -> Option<u64> {
        if self.mode == VmxMode::VmxRootRing0 {
            return Some(gpa);
        }
        if self.eptp == 0 {
            return None;
        }
        let page = gpa & !(EPT_PAGE_SIZE - 1);
        let off = gpa & (EPT_PAGE_SIZE - 1);
        let mut i = 0;
        while i < self.ept_page_count {
            let e = self.ept_pages[i];
            if e.is_present() && e.gpa_page == page {
                let allowed = match access {
                    EptAccess::Read => (e.perms & EPT_READ) != 0,
                    EptAccess::Write => (e.perms & EPT_WRITE) != 0,
                    EptAccess::Exec => (e.perms & EPT_EXEC) != 0 && (e.perms & EPT_READ) != 0,
                };
                return if allowed { Some(e.hpa_page | off) } else { None };
            }
            i += 1;
        }
        None
    }

    /// Check that every byte in `[iova, iova + len)` is authorized by locked 4KB `VT-d` SLPT.
    pub fn check_vtd_dma_range(&self, iova: u64, len: u64) -> Result<(), VmExitCause> {
        if self.vtd_rtaddr == 0 || !self.vtd_locked || len == 0 {
            return Err(VmExitCause::VtdDmaFault);
        }
        let Some(end) = iova.checked_add(len) else {
            return Err(VmExitCause::VtdDmaFault);
        };
        let mut cur_page = iova & !(EPT_PAGE_SIZE - 1);
        let last_page = (end - 1) & !(EPT_PAGE_SIZE - 1);
        loop {
            let mut found = false;
            let mut i = 0;
            while i < self.vtd_page_count {
                let e = self.vtd_pages[i];
                if e.iova_page == cur_page && e.allows_rw() && e.is_locked() {
                    found = true;
                    break;
                }
                i += 1;
            }
            if !found {
                return Err(VmExitCause::VtdDmaFault);
            }
            if cur_page == last_page {
                break;
            }
            cur_page = cur_page
                .checked_add(EPT_PAGE_SIZE)
                .ok_or(VmExitCause::VtdDmaFault)?;
        }
        Ok(())
    }

    /// Execute up to `max_cycles` instructions against caller-supplied DRAM rooted at `STAGE0_VMX_MONITOR_BASE`.
    pub fn run(&mut self, ram: &mut [u8], max_cycles: u64) -> (HaltReason, u64) {
        let start = self.cycles;
        loop {
            if self.cycles - start >= max_cycles {
                return (HaltReason::CycleBudgetExceeded, self.cycles - start);
            }
            if let Some(reason) = self.step(ram) {
                return (reason, self.cycles - start);
            }
        }
    }

    /// Execute a single deterministic x86-64 instruction with EPT, VT-d, and CT trace logging.
    pub fn step(&mut self, ram: &mut [u8]) -> Option<HaltReason> {
        let rip = self.rip;
        self.cycles = self.cycles.wrapping_add(1);
        self.ct_trace.record(rip, CtTraceKind::Fetch, rip);

        // Fetch up to MAX_INSN_LEN bytes through EPT execute check
        let mut fetch_buf = [0u8; MAX_INSN_LEN];
        let mut fetched = 0usize;
        while fetched < MAX_INSN_LEN {
            let Some(addr) = rip.checked_add(fetched as u64) else {
                break;
            };
            let Some(hpa) = self.translate_ept_byte(addr, EptAccess::Exec) else {
                if fetched == 0 {
                    return Some(HaltReason::VmExit {
                        cause: VmExitCause::EptViolationExec,
                        rip,
                        fault_gpa: addr,
                    });
                }
                break;
            };
            let Some(b) = read_ram_byte(ram, hpa) else {
                if fetched == 0 {
                    return Some(HaltReason::VmExit {
                        cause: VmExitCause::EptViolationExec,
                        rip,
                        fault_gpa: addr,
                    });
                }
                break;
            };
            fetch_buf[fetched] = b;
            fetched += 1;
        }

        let (inst, len) = match decode(&fetch_buf[..fetched]) {
            Ok(v) => v,
            Err(_) => {
                return Some(HaltReason::VmExit {
                    cause: VmExitCause::IllegalInstruction,
                    rip,
                    fault_gpa: rip,
                });
            }
        };

        let mut next_rip = rip.wrapping_add(len as u64);

        match inst {
            Instruction::MovReg { dst, src } => {
                self.regs[dst as usize] = self.regs[src as usize];
            }
            Instruction::MovImm64 { dst, imm } => {
                self.regs[dst as usize] = imm;
            }
            Instruction::MovImm32 { dst, imm } => {
                self.regs[dst as usize] = (imm as i64) as u64;
            }
            Instruction::Cmov { cond, dst, src } => {
                // Branchless constant-time select (mask-based, no branch in CtTraceLog!)
                let take = self.rflags.eval(cond) as u64;
                let mask = 0u64.wrapping_sub(take);
                self.regs[dst as usize] =
                    (self.regs[src as usize] & mask) | (self.regs[dst as usize] & !mask);
            }
            Instruction::AddReg { dst, src } => {
                let res = self
                    .rflags
                    .update_add(self.regs[dst as usize], self.regs[src as usize]);
                self.regs[dst as usize] = res;
            }
            Instruction::AddImm { dst, imm } => {
                let res = self
                    .rflags
                    .update_add(self.regs[dst as usize], (imm as i64) as u64);
                self.regs[dst as usize] = res;
            }
            Instruction::SubReg { dst, src } => {
                let res = self
                    .rflags
                    .update_sub(self.regs[dst as usize], self.regs[src as usize]);
                self.regs[dst as usize] = res;
            }
            Instruction::SubImm { dst, imm } => {
                let res = self
                    .rflags
                    .update_sub(self.regs[dst as usize], (imm as i64) as u64);
                self.regs[dst as usize] = res;
            }
            Instruction::XorReg { dst, src } => {
                let res = self.regs[dst as usize] ^ self.regs[src as usize];
                self.rflags.update_logic(res);
                self.regs[dst as usize] = res;
            }
            Instruction::XorImm { dst, imm } => {
                let res = self.regs[dst as usize] ^ ((imm as i64) as u64);
                self.rflags.update_logic(res);
                self.regs[dst as usize] = res;
            }
            Instruction::AndReg { dst, src } => {
                let res = self.regs[dst as usize] & self.regs[src as usize];
                self.rflags.update_logic(res);
                self.regs[dst as usize] = res;
            }
            Instruction::AndImm { dst, imm } => {
                let res = self.regs[dst as usize] & ((imm as i64) as u64);
                self.rflags.update_logic(res);
                self.regs[dst as usize] = res;
            }
            Instruction::OrReg { dst, src } => {
                let res = self.regs[dst as usize] | self.regs[src as usize];
                self.rflags.update_logic(res);
                self.regs[dst as usize] = res;
            }
            Instruction::ShlImm { dst, shift } => {
                let res = self.regs[dst as usize] << (shift & 63);
                self.rflags.update_logic(res);
                self.regs[dst as usize] = res;
            }
            Instruction::ShrImm { dst, shift } => {
                let res = self.regs[dst as usize] >> (shift & 63);
                self.rflags.update_logic(res);
                self.regs[dst as usize] = res;
            }
            Instruction::CmpReg { lhs, rhs } => {
                let _ = self
                    .rflags
                    .update_sub(self.regs[lhs as usize], self.regs[rhs as usize]);
            }
            Instruction::CmpImm { lhs, imm } => {
                let _ = self
                    .rflags
                    .update_sub(self.regs[lhs as usize], (imm as i64) as u64);
            }
            Instruction::Load8 { dst, base, disp } => {
                let addr = self.regs[base as usize].wrapping_add((disp as i64) as u64);
                self.ct_trace.record(rip, CtTraceKind::MemRead, addr);
                match self.load_bytes(ram, addr, 1) {
                    Ok(v) => self.regs[dst as usize] = v & 0xFF,
                    Err((cause, fault_gpa)) => {
                        return Some(HaltReason::VmExit { cause, rip, fault_gpa });
                    }
                }
            }
            Instruction::Load32 { dst, base, disp } => {
                let addr = self.regs[base as usize].wrapping_add((disp as i64) as u64);
                self.ct_trace.record(rip, CtTraceKind::MemRead, addr);
                match self.load_bytes(ram, addr, 4) {
                    Ok(v) => self.regs[dst as usize] = v & 0xFFFF_FFFF,
                    Err((cause, fault_gpa)) => {
                        return Some(HaltReason::VmExit { cause, rip, fault_gpa });
                    }
                }
            }
            Instruction::Load64 { dst, base, disp } => {
                let addr = self.regs[base as usize].wrapping_add((disp as i64) as u64);
                self.ct_trace.record(rip, CtTraceKind::MemRead, addr);
                match self.load_bytes(ram, addr, 8) {
                    Ok(v) => self.regs[dst as usize] = v,
                    Err((cause, fault_gpa)) => {
                        return Some(HaltReason::VmExit { cause, rip, fault_gpa });
                    }
                }
            }
            Instruction::Store8 { base, disp, src } => {
                let addr = self.regs[base as usize].wrapping_add((disp as i64) as u64);
                self.ct_trace.record(rip, CtTraceKind::MemWrite, addr);
                let val = self.regs[src as usize];
                if let Err((cause, fault_gpa)) = self.store_bytes(ram, addr, 1, val, rip) {
                    return Some(HaltReason::VmExit { cause, rip, fault_gpa });
                }
            }
            Instruction::Store32 { base, disp, src } => {
                let addr = self.regs[base as usize].wrapping_add((disp as i64) as u64);
                self.ct_trace.record(rip, CtTraceKind::MemWrite, addr);
                let val = self.regs[src as usize];
                if let Err((cause, fault_gpa)) = self.store_bytes(ram, addr, 4, val, rip) {
                    return Some(HaltReason::VmExit { cause, rip, fault_gpa });
                }
            }
            Instruction::Store64 { base, disp, src } => {
                let addr = self.regs[base as usize].wrapping_add((disp as i64) as u64);
                self.ct_trace.record(rip, CtTraceKind::MemWrite, addr);
                let val = self.regs[src as usize];
                if let Err((cause, fault_gpa)) = self.store_bytes(ram, addr, 8, val, rip) {
                    return Some(HaltReason::VmExit { cause, rip, fault_gpa });
                }
            }
            Instruction::Nop => {}
            Instruction::Lfence => {
                self.ct_trace.record(rip, CtTraceKind::Lfence, 0);
            }
            Instruction::Mfence => {
                self.ct_trace.record(rip, CtTraceKind::Mfence, 0);
            }
            Instruction::JmpRel32 { rel } => {
                let tgt = next_rip.wrapping_add((rel as i64) as u64);
                self.ct_trace.record(rip, CtTraceKind::BranchTaken, tgt);
                next_rip = tgt;
            }
            Instruction::JccRel32 { cond, rel } => {
                if self.rflags.eval(cond) {
                    let tgt = next_rip.wrapping_add((rel as i64) as u64);
                    self.ct_trace.record(rip, CtTraceKind::BranchTaken, tgt);
                    next_rip = tgt;
                } else {
                    self.ct_trace
                        .record(rip, CtTraceKind::BranchNotTaken, next_rip);
                }
            }
            Instruction::JmpReg { target } => {
                let tgt = self.regs[target as usize];
                self.ct_trace.record(rip, CtTraceKind::BranchTaken, tgt);
                next_rip = tgt;
            }
            Instruction::Ret => {
                self.rip = next_rip;
                return Some(HaltReason::RetExit {
                    exit_code: self.regs[reg::RAX as usize],
                });
            }
            Instruction::Hlt => {
                self.rip = next_rip;
                return Some(HaltReason::HltExit {
                    syscall_id: self.regs[reg::RAX as usize],
                    exit_code: self.regs[reg::RDI as usize],
                });
            }
            Instruction::Vmcall => {
                self.rip = next_rip;
                return Some(HaltReason::VmcallExit {
                    syscall_id: self.regs[reg::RAX as usize],
                    exit_code: self.regs[reg::RDI as usize],
                });
            }
            Instruction::Rdtsc => {
                return Some(HaltReason::VmExit {
                    cause: VmExitCause::TimingChannelDenied,
                    rip,
                    fault_gpa: 0,
                });
            }
            Instruction::Rdmsr
            | Instruction::Wrmsr
            | Instruction::MovFromCr { .. }
            | Instruction::MovToCr { .. }
            | Instruction::Cli
            | Instruction::Sti
            | Instruction::Invd
            | Instruction::Vmlaunch
            | Instruction::Vmxoff => {
                return Some(HaltReason::VmExit {
                    cause: VmExitCause::PrivilegedInstruction,
                    rip,
                    fault_gpa: 0,
                });
            }
        }

        self.rip = next_rip;
        None
    }

    fn load_bytes(&self, ram: &[u8], gpa: u64, width: usize) -> Result<u64, (VmExitCause, u64)> {
        let mut out = 0u64;
        let mut i = 0;
        while i < width {
            let Some(addr) = gpa.checked_add(i as u64) else {
                return Err((VmExitCause::EptViolationRead, gpa));
            };
            let Some(hpa) = self.translate_ept_byte(addr, EptAccess::Read) else {
                return Err((VmExitCause::EptViolationRead, addr));
            };
            let byte = if hpa >= UART_MMIO_BASE && hpa < UART_MMIO_BASE + UART_MMIO_SIZE {
                // MMIO status read: TX ready (bit 5) + DMA idle (bit 0)
                if hpa == UART_MMIO_BASE + 5 { 0x20 } else { 0x01 }
            } else {
                read_ram_byte(ram, hpa).ok_or((VmExitCause::EptViolationRead, addr))?
            };
            out |= (byte as u64) << (i * 8);
            i += 1;
        }
        Ok(out)
    }

    fn store_bytes(
        &mut self,
        ram: &mut [u8],
        gpa: u64,
        width: usize,
        val: u64,
        rip: u64,
    ) -> Result<(), (VmExitCause, u64)> {
        // Validate EPT write permission on every byte before mutating state
        let mut i = 0;
        while i < width {
            let Some(addr) = gpa.checked_add(i as u64) else {
                return Err((VmExitCause::EptViolationWrite, gpa));
            };
            if self.translate_ept_byte(addr, EptAccess::Write).is_none() {
                return Err((VmExitCause::EptViolationWrite, addr));
            }
            i += 1;
        }

        // Authorized MMIO console & VT-d DMA doorbell
        if gpa >= UART_MMIO_BASE && gpa < UART_MMIO_BASE + UART_MMIO_SIZE {
            let off = gpa - UART_MMIO_BASE;
            if off == 0 {
                if self.uart_tx_len < CORE_UART_TX_CAP {
                    self.uart_tx_buf[self.uart_tx_len] = (val & 0xFF) as u8;
                    self.uart_tx_len += 1;
                }
                return Ok(());
            }
            if off == DMA_DOORBELL_OFFSET && (val & 1) != 0 {
                // Hardware VT-d DMA engine fetches descriptor from [VTD_DMA_BASE + 0x10..0x20)
                let desc_gpa = read_ram_u64(ram, VTD_DMA_BASE + 0x10)
                    .ok_or((VmExitCause::VtdDmaFault, VTD_DMA_BASE + 0x10))?;
                let desc_len = read_ram_u64(ram, VTD_DMA_BASE + 0x18)
                    .ok_or((VmExitCause::VtdDmaFault, VTD_DMA_BASE + 0x18))?;
                if let Err(cause) = self.check_vtd_dma_range(desc_gpa, desc_len) {
                    return Err((cause, desc_gpa));
                }
                self.dma_transfers_completed = self.dma_transfers_completed.wrapping_add(1);
                self.last_dma_gpa = desc_gpa;
                self.last_dma_len = desc_len;
                self.ct_trace.record(rip, CtTraceKind::VtdDma, desc_gpa);
                return Ok(());
            }
            return Ok(());
        }

        // Normal EPT-backed DRAM write
        let mut j = 0;
        while j < width {
            let addr = gpa + (j as u64);
            let hpa = self
                .translate_ept_byte(addr, EptAccess::Write)
                .ok_or((VmExitCause::EptViolationWrite, addr))?;
            write_ram_byte(ram, hpa, ((val >> (j * 8)) & 0xFF) as u8)
                .ok_or((VmExitCause::EptViolationWrite, addr))?;
            j += 1;
        }
        Ok(())
    }
}

#[inline]
fn read_ram_byte(ram: &[u8], hpa: u64) -> Option<u8> {
    if hpa < STAGE0_VMX_MONITOR_BASE {
        return None;
    }
    let off = (hpa - STAGE0_VMX_MONITOR_BASE) as usize;
    ram.get(off).copied()
}

#[inline]
fn read_ram_u64(ram: &[u8], hpa: u64) -> Option<u64> {
    let mut b = [0u8; 8];
    let mut i = 0;
    while i < 8 {
        b[i] = read_ram_byte(ram, hpa.checked_add(i as u64)?)?;
        i += 1;
    }
    Some(u64::from_le_bytes(b))
}

#[inline]
fn write_ram_byte(ram: &mut [u8], hpa: u64, byte: u8) -> Option<()> {
    if hpa < STAGE0_VMX_MONITOR_BASE {
        return None;
    }
    let off = (hpa - STAGE0_VMX_MONITOR_BASE) as usize;
    let slot = ram.get_mut(off)?;
    *slot = byte;
    Some(())
}

/// Host execution outcome returned by [`X86_64Emulator`].
#[cfg(any(feature = "std", test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunOutcome {
    pub halt: HaltReason,
    pub cycles: u64,
    pub uart_tx: std::vec::Vec<u8>,
    pub ct_trace_digest: u64,
    pub ct_trace_events: u64,
    pub dma_transfers: u64,
}

/// Ergonomic `std` host wrapper around [`X86_64Core`] with 320 KiB DRAM.
#[cfg(any(feature = "std", test))]
pub struct X86_64Emulator {
    pub core: X86_64Core,
    pub ram: std::vec::Vec<u8>,
}

#[cfg(any(feature = "std", test))]
impl Default for X86_64Emulator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(feature = "std", test))]
impl X86_64Emulator {
    pub fn new() -> Self {
        let mut ram = std::vec![0u8; DEFAULT_RAM_SIZE];
        // Plant sentinel secret in Stage-0 VMX-Root Monitor RAM to prove non-leakage
        ram[0..8].copy_from_slice(&0xDEAD_C0DE_57A6_E000u64.to_le_bytes());
        Self {
            core: X86_64Core::new(),
            ram,
        }
    }

    pub fn load_ram(&mut self, addr: u64, data: &[u8]) -> Result<(), &'static str> {
        if addr < STAGE0_VMX_MONITOR_BASE {
            return Err("address below DRAM base");
        }
        let off = (addr - STAGE0_VMX_MONITOR_BASE) as usize;
        let end = off.checked_add(data.len()).ok_or("RAM offset overflow")?;
        if end > self.ram.len() {
            return Err("payload exceeds DRAM size");
        }
        self.ram[off..end].copy_from_slice(data);
        Ok(())
    }

    pub fn peek_ram(&self, addr: u64) -> Option<u8> {
        read_ram_byte(&self.ram, addr)
    }

    pub fn configure_ept_and_vtd_firewall(&mut self) {
        self.core.configure_ept_and_vtd_firewall();
    }

    pub fn run(&mut self, max_cycles: u64) -> RunOutcome {
        let (halt, cycles) = self.core.run(&mut self.ram, max_cycles);
        RunOutcome {
            halt,
            cycles,
            uart_tx: self.core.uart_output().to_vec(),
            ct_trace_digest: self.core.ct_trace.digest(),
            ct_trace_events: self.core.ct_trace.total_events(),
            dma_transfers: self.core.dma_transfers_completed,
        }
    }

    /// Load an x86-64 `.pcbm` `.text` payload into `GUEST_CODE_BASE`, lock the 4KB `EPT` +
    /// `VT-d` firewall, seed secret `RDI` & untrusted index `RSI`, drop to VMX Non-Root Guest,
    /// and execute with cycle watchdog `max_cycles`.
    pub fn run_guest_payload(
        &mut self,
        text: &[u8],
        entry_offset: u32,
        rdi_secret: u64,
        rsi_untrusted_idx: u64,
        max_cycles: u64,
    ) -> RunOutcome {
        self.load_ram(GUEST_CODE_BASE, text)
            .expect("guest .text fits in GUEST_CODE window");
        self.configure_ept_and_vtd_firewall();
        self.core.mode = VmxMode::VmxNonRootGuest;
        self.core.rip = GUEST_CODE_BASE + (entry_offset as u64);
        self.core.regs = [0; 16];
        self.core.regs[reg::RDI as usize] = rdi_secret;
        self.core.regs[reg::RSI as usize] = rsi_untrusted_idx;
        self.core.clear_uart_output();
        self.core.ct_trace = CtTraceLog::new();
        self.run(max_cycles)
    }
}
