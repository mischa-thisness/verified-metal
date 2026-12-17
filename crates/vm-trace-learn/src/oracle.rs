//! Realistic stateful hardware peripheral oracles implementing `MealyOracle<HwAction, HwResponse>`.
//!
//! Models three commercial / consumer hardware DMA peripherals:
//! 1. `VirtioNetOracle` — VirtIO 1.2 Modern MMIO/PCI Network Queue (7 minimal states)
//! 2. `NvmeQueueOracle` — PCIe NVMe `CC.EN` / `CSTS.RDY` / Intel `VT-d` / `ASQ` / `SQ0TDBL` / `MSI-X` (8 minimal states)
//! 3. `AppleDcpDartOracle` — Apple Silicon `DCP` / `Apple DART` / 2-deep scanout swapchain / `dsb sy` / `AIC2` (8 minimal states)

use vmt_format::TargetArch;

use crate::lstar::MealyOracle;

/// Canonical abstract hardware boundary action alphabet $\Sigma_{\text{hw}}$.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HwAction {
    /// Hardware reset (clears sticky faults and returns peripheral to power-on state).
    Reset,
    /// VirtIO `ACKNOWLEDGE|DRIVER`, NVMe `CC.EN=1`, or Apple Silicon `DCP` power-on/boot control.
    SetAckDriver,
    /// Stage-0 IOMMU stream/context table lock (VirtIO IOMMU / Intel VT-d / Apple DART).
    LockIommu,
    /// Program DMA descriptor/queue/scanout base address inside the locked IOMMU aperture.
    SetQueueDesc,
    /// Issue architecture memory barrier (`fence`/`sfence`/`dsb sy`) followed by queue/frame doorbell write.
    BarrierAndNotify,
    /// Read peripheral status / `CSTS.RDY` / ISR register.
    ReadStatus,
    /// Write-1-to-Clear (W1C) interrupt completion acknowledgment (VirtIO ISR / NVMe MSI-X / Apple AIC2).
    AckIrqW1C,
    /// Adversarial / buggy doorbell write WITHOUT a preceding memory barrier (ordering hazard).
    BadUnfencedNotify,
    /// Adversarial / buggy DMA base pointer outside locked IOMMU aperture aliasing Stage-0 monitor RAM.
    BadRogueDma,
}

impl HwAction {
    /// Returns the complete canonical 9-symbol hardware action alphabet.
    pub fn all() -> Vec<Self> {
        vec![
            Self::Reset,
            Self::SetAckDriver,
            Self::LockIommu,
            Self::SetQueueDesc,
            Self::BarrierAndNotify,
            Self::ReadStatus,
            Self::AckIrqW1C,
            Self::BadUnfencedNotify,
            Self::BadRogueDma,
        ]
    }

    /// Returns the canonical symbolic identifier used in `.hcd` contracts and SMT-LIB2 exports.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reset => "Reset",
            Self::SetAckDriver => "SetAckDriver",
            Self::LockIommu => "LockIommu",
            Self::SetQueueDesc => "SetQueueDesc",
            Self::BarrierAndNotify => "BarrierAndNotify",
            Self::ReadStatus => "ReadStatus",
            Self::AckIrqW1C => "AckIrqW1C",
            Self::BadUnfencedNotify => "BadUnfencedNotify",
            Self::BadRogueDma => "BadRogueDma",
        }
    }

    /// Returns `true` if this action represents an illegal barrier or DMA fault injection.
    #[inline]
    pub const fn is_fault_action(self) -> bool {
        matches!(self, Self::BadUnfencedNotify | Self::BadRogueDma)
    }

    /// Returns `true` if this action is a memory-barrier-sensitive doorbell transition.
    #[inline]
    pub const fn requires_barrier(self) -> bool {
        matches!(self, Self::BarrierAndNotify | Self::BadUnfencedNotify)
    }

    /// Returns `true` if this action requires the Stage-0 IOMMU stream lock.
    #[inline]
    pub const fn requires_iommu_lock(self) -> bool {
        matches!(
            self,
            Self::SetQueueDesc | Self::BarrierAndNotify | Self::BadRogueDma
        )
    }
}

/// Canonical observable hardware boundary response alphabet $\Omega_{\text{hw}}$.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HwResponse {
    ResetOk,
    AckOk,
    IommuLockedOk,
    QueueArmedOk,
    DoorbellAccepted,
    IrqClearedW1C,
    StatusReset,
    StatusPollBusy,
    StatusInit,
    StatusIommuReady,
    StatusArmed,
    StatusIrqPending,
    StatusFaultBarrier,
    StatusFaultIommu,
    IllegalOrder,
    FaultMissingBarrier,
    FaultRogueDma,
    FaultLatched,
}

impl HwResponse {
    /// Returns the canonical symbolic response name.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ResetOk => "ResetOk",
            Self::AckOk => "AckOk",
            Self::IommuLockedOk => "IommuLockedOk",
            Self::QueueArmedOk => "QueueArmedOk",
            Self::DoorbellAccepted => "DoorbellAccepted",
            Self::IrqClearedW1C => "IrqClearedW1C",
            Self::StatusReset => "StatusReset",
            Self::StatusPollBusy => "StatusPollBusy",
            Self::StatusInit => "StatusInit",
            Self::StatusIommuReady => "StatusIommuReady",
            Self::StatusArmed => "StatusArmed",
            Self::StatusIrqPending => "StatusIrqPending",
            Self::StatusFaultBarrier => "StatusFaultBarrier",
            Self::StatusFaultIommu => "StatusFaultIommu",
            Self::IllegalOrder => "IllegalOrder",
            Self::FaultMissingBarrier => "FaultMissingBarrier",
            Self::FaultRogueDma => "FaultRogueDma",
            Self::FaultLatched => "FaultLatched",
        }
    }

    /// Returns `true` if this response indicates a latched or triggered security/ordering fault.
    #[inline]
    pub const fn is_fault(self) -> bool {
        matches!(
            self,
            Self::StatusFaultBarrier
                | Self::StatusFaultIommu
                | Self::FaultMissingBarrier
                | Self::FaultRogueDma
                | Self::FaultLatched
        )
    }
}

/// Hardware peripheral metadata profile pairing an oracle with its physical memory map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeripheralProfile {
    pub device_id: &'static str,
    pub compatible: &'static str,
    pub target_arch: TargetArch,
    pub mmio_base: u64,
    pub mmio_size: u64,
    pub iommu_aperture_base: u64,
    pub iommu_aperture_size: u64,
    pub expected_minimal_states: usize,
}

// ============================================================================
// 1. VirtioNetOracle (7 minimal states)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VirtioState {
    PowerReset,
    DriverAcked,
    IommuLocked,
    QueueArmed,
    IoIrqPending,
    FaultBarrier,
    FaultIommu,
}

/// Stateful VirtIO-Net 1.2 Modern MMIO/PCI queue hardware oracle (exact 7-state minimal FSM).
///
/// Enforces:
/// `Reset -> SetAckDriver -> LockIommu -> SetQueueDesc -> BarrierAndNotify <-> AckIrqW1C`,
/// with sticky fault latches on `BadUnfencedNotify` (missing fence before `QueueNotify`)
/// and `BadRogueDma` (`QueueDesc` aliasing Stage-0 monitor RAM outside the IOMMU aperture).
#[derive(Clone, Debug)]
pub struct VirtioNetOracle {
    state: VirtioState,
}

impl VirtioNetOracle {
    pub const fn new() -> Self {
        Self {
            state: VirtioState::PowerReset,
        }
    }

    pub const fn profile() -> PeripheralProfile {
        PeripheralProfile {
            device_id: "virtio-net-mmio",
            compatible: "virtio,mmio-net-1.2",
            target_arch: TargetArch::Rv64gc,
            mmio_base: 0x1000_1000,
            mmio_size: 0x0000_1000,
            iommu_aperture_base: 0x8020_0000,
            iommu_aperture_size: 0x0010_0000,
            expected_minimal_states: 7,
        }
    }
}

impl Default for VirtioNetOracle {
    fn default() -> Self {
        Self::new()
    }
}

impl MealyOracle<HwAction, HwResponse> for VirtioNetOracle {
    fn reset(&mut self) {
        self.state = VirtioState::PowerReset;
    }

    fn step(&mut self, input: HwAction) -> HwResponse {
        use HwAction::*;
        use HwResponse::*;
        use VirtioState::*;

        if input == Reset {
            self.state = PowerReset;
            return ResetOk;
        }

        match self.state {
            FaultBarrier => match input {
                ReadStatus => StatusFaultBarrier,
                _ => FaultLatched,
            },
            FaultIommu => match input {
                ReadStatus => StatusFaultIommu,
                _ => FaultLatched,
            },
            _ => match input {
                BadUnfencedNotify => {
                    self.state = FaultBarrier;
                    FaultMissingBarrier
                }
                BadRogueDma => {
                    self.state = FaultIommu;
                    FaultRogueDma
                }
                _ => match (self.state, input) {
                    (PowerReset, SetAckDriver) => {
                        self.state = DriverAcked;
                        AckOk
                    }
                    (PowerReset, ReadStatus) => StatusReset,

                    (DriverAcked, LockIommu) => {
                        self.state = IommuLocked;
                        IommuLockedOk
                    }
                    (DriverAcked, ReadStatus) => StatusInit,

                    (IommuLocked, SetQueueDesc) => {
                        self.state = QueueArmed;
                        QueueArmedOk
                    }
                    (IommuLocked, ReadStatus) => StatusIommuReady,

                    (QueueArmed, BarrierAndNotify) => {
                        self.state = IoIrqPending;
                        DoorbellAccepted
                    }
                    (QueueArmed, ReadStatus) => StatusArmed,

                    (IoIrqPending, BarrierAndNotify) => DoorbellAccepted,
                    (IoIrqPending, AckIrqW1C) => {
                        self.state = QueueArmed;
                        IrqClearedW1C
                    }
                    (IoIrqPending, ReadStatus) => StatusIrqPending,

                    _ => IllegalOrder,
                },
            },
        }
    }
}

// ============================================================================
// 2. NvmeQueueOracle (8 minimal states)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NvmeState {
    Disabled,
    CtrlEnabling,
    CtrlReady,
    VtdLocked,
    AsqArmed,
    SqActiveMsixPending,
    FaultBarrier,
    FaultIommu,
}

/// Stateful PCIe NVMe 2.0 Admin/Submission Queue + Intel VT-d + MSI-X oracle (exact 8-state minimal FSM).
///
/// Models real `CC.EN` -> `CSTS.RDY` polling convergence: after `SetAckDriver` (`CC.EN=1`),
/// the controller enters `CtrlEnabling` where `CSTS.RDY` reads `0` (`StatusPollBusy`) and
/// converges to `CtrlReady` on the status poll before `LockIommu` (`VT-d`) -> `SetQueueDesc` (`ASQ`)
/// -> `BarrierAndNotify` (`sfence` + `SQ0TDBL`) <-> `AckIrqW1C` (`MSI-X` W1C completion).
#[derive(Clone, Debug)]
pub struct NvmeQueueOracle {
    state: NvmeState,
}

impl NvmeQueueOracle {
    pub const fn new() -> Self {
        Self {
            state: NvmeState::Disabled,
        }
    }

    pub const fn profile() -> PeripheralProfile {
        PeripheralProfile {
            device_id: "pcie-nvme-queue",
            compatible: "pciexclass,010802",
            target_arch: TargetArch::X86_64,
            mmio_base: 0xD100_0000,
            mmio_size: 0x0000_4000,
            iommu_aperture_base: 0x8020_0000,
            iommu_aperture_size: 0x0010_0000,
            expected_minimal_states: 8,
        }
    }
}

impl Default for NvmeQueueOracle {
    fn default() -> Self {
        Self::new()
    }
}

impl MealyOracle<HwAction, HwResponse> for NvmeQueueOracle {
    fn reset(&mut self) {
        self.state = NvmeState::Disabled;
    }

    fn step(&mut self, input: HwAction) -> HwResponse {
        use HwAction::*;
        use HwResponse::*;
        use NvmeState::*;

        if input == Reset {
            self.state = Disabled;
            return ResetOk;
        }

        match self.state {
            FaultBarrier => match input {
                ReadStatus => StatusFaultBarrier,
                _ => FaultLatched,
            },
            FaultIommu => match input {
                ReadStatus => StatusFaultIommu,
                _ => FaultLatched,
            },
            _ => match input {
                BadUnfencedNotify => {
                    self.state = FaultBarrier;
                    FaultMissingBarrier
                }
                BadRogueDma => {
                    self.state = FaultIommu;
                    FaultRogueDma
                }
                _ => match (self.state, input) {
                    (Disabled, SetAckDriver) => {
                        self.state = CtrlEnabling;
                        AckOk
                    }
                    (Disabled, ReadStatus) => StatusReset,

                    // Real NVMe CSTS.RDY status poll convergence step
                    (CtrlEnabling, ReadStatus) => {
                        self.state = CtrlReady;
                        StatusPollBusy
                    }

                    (CtrlReady, LockIommu) => {
                        self.state = VtdLocked;
                        IommuLockedOk
                    }
                    (CtrlReady, ReadStatus) => StatusInit,

                    (VtdLocked, SetQueueDesc) => {
                        self.state = AsqArmed;
                        QueueArmedOk
                    }
                    (VtdLocked, ReadStatus) => StatusIommuReady,

                    (AsqArmed, BarrierAndNotify) => {
                        self.state = SqActiveMsixPending;
                        DoorbellAccepted
                    }
                    (AsqArmed, ReadStatus) => StatusArmed,

                    (SqActiveMsixPending, BarrierAndNotify) => DoorbellAccepted,
                    (SqActiveMsixPending, AckIrqW1C) => {
                        self.state = AsqArmed;
                        IrqClearedW1C
                    }
                    (SqActiveMsixPending, ReadStatus) => StatusIrqPending,

                    _ => IllegalOrder,
                },
            },
        }
    }
}

// ============================================================================
// 3. AppleDcpDartOracle (8 minimal states — requires depth-2 L* suffix!)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AppleDcpState {
    PoweredOff,
    DcpPowered,
    DartLocked,
    ScanoutArmed,
    FrameActive1,
    FrameActive2,
    FaultBarrier,
    FaultIommu,
}

/// Stateful Apple Silicon `DCP` Display Co-Processor + `Apple DART` IOMMU + `AIC2` oracle
/// (exact 8-state minimal FSM).
///
/// Models a 2-deep double-buffered scanout swapchain (`FrameActive1` vs `FrameActive2`) where
/// BOTH states have identical 1-step responses on every action in $\Sigma$, forcing Angluin $L^*$
/// to discover a multi-symbol distinguishing suffix (e.g., `[AckIrqW1C, AckIrqW1C]` or
/// `[AckIrqW1C, ReadStatus]`) via W-Method counterexample decomposition!
#[derive(Clone, Debug)]
pub struct AppleDcpDartOracle {
    state: AppleDcpState,
}

impl AppleDcpDartOracle {
    pub const fn new() -> Self {
        Self {
            state: AppleDcpState::PoweredOff,
        }
    }

    pub const fn profile() -> PeripheralProfile {
        PeripheralProfile {
            device_id: "apple-dcp-dart",
            compatible: "apple,dcp-t6041",
            target_arch: TargetArch::AArch64,
            mmio_base: 0x2_31C0_0000,
            mmio_size: 0x0000_4000,
            iommu_aperture_base: 0x8020_0000,
            iommu_aperture_size: 0x0010_0000,
            expected_minimal_states: 8,
        }
    }
}

impl Default for AppleDcpDartOracle {
    fn default() -> Self {
        Self::new()
    }
}

impl MealyOracle<HwAction, HwResponse> for AppleDcpDartOracle {
    fn reset(&mut self) {
        self.state = AppleDcpState::PoweredOff;
    }

    fn step(&mut self, input: HwAction) -> HwResponse {
        use AppleDcpState::*;
        use HwAction::*;
        use HwResponse::*;

        if input == Reset {
            self.state = PoweredOff;
            return ResetOk;
        }

        match self.state {
            FaultBarrier => match input {
                ReadStatus => StatusFaultBarrier,
                _ => FaultLatched,
            },
            FaultIommu => match input {
                ReadStatus => StatusFaultIommu,
                _ => FaultLatched,
            },
            _ => match input {
                BadUnfencedNotify => {
                    self.state = FaultBarrier;
                    FaultMissingBarrier
                }
                BadRogueDma => {
                    self.state = FaultIommu;
                    FaultRogueDma
                }
                _ => match (self.state, input) {
                    (PoweredOff, SetAckDriver) => {
                        self.state = DcpPowered;
                        AckOk
                    }
                    (PoweredOff, ReadStatus) => StatusReset,

                    (DcpPowered, LockIommu) => {
                        self.state = DartLocked;
                        IommuLockedOk
                    }
                    (DcpPowered, ReadStatus) => StatusInit,

                    (DartLocked, SetQueueDesc) => {
                        self.state = ScanoutArmed;
                        QueueArmedOk
                    }
                    (DartLocked, ReadStatus) => StatusIommuReady,

                    (ScanoutArmed, BarrierAndNotify) => {
                        self.state = FrameActive1;
                        DoorbellAccepted
                    }
                    (ScanoutArmed, ReadStatus) => StatusArmed,

                    // 2-deep double-buffered swapchain:
                    // FrameActive1 and FrameActive2 share identical 1-step outputs on all 9 inputs,
                    // distinguished only by depth-2 suffixes such as [AckIrqW1C, ReadStatus]
                    // or [AckIrqW1C, AckIrqW1C].
                    (FrameActive1, BarrierAndNotify) => {
                        self.state = FrameActive2;
                        DoorbellAccepted
                    }
                    (FrameActive1, AckIrqW1C) => {
                        self.state = ScanoutArmed;
                        IrqClearedW1C
                    }
                    (FrameActive1, ReadStatus) => StatusIrqPending,

                    (FrameActive2, BarrierAndNotify) => DoorbellAccepted,
                    (FrameActive2, AckIrqW1C) => {
                        self.state = FrameActive1;
                        IrqClearedW1C
                    }
                    (FrameActive2, ReadStatus) => StatusIrqPending,

                    _ => IllegalOrder,
                },
            },
        }
    }
}

// ============================================================================
// 4. VirtioBlkOracle (8 minimal states — strict non-reentrant block IRQ queue)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VirtioBlkState {
    PowerReset,
    FeaturesNegotiated,
    DriverReady,
    IommuLocked,
    BlkQueueArmed,
    BlkIrqPending,
    FaultBarrier,
    FaultIommu,
}

/// Stateful VirtIO-Blk 1.2 Modern MMIO block-queue hardware twin (exact 8-state minimal FSM).
///
/// Matches QEMU `virtio-blk` feature-negotiation (`FEATURES_OK` poll) and enforces strict
/// non-reentrant DMA request/completion discipline: while an unmasked completion IRQ is pending
/// (`BlkIrqPending`), issuing another `BarrierAndNotify` before `AckIrqW1C` is rejected with
/// `IllegalOrder`.
#[derive(Clone, Debug)]
pub struct VirtioBlkOracle {
    state: VirtioBlkState,
}

impl VirtioBlkOracle {
    pub const fn new() -> Self {
        Self {
            state: VirtioBlkState::PowerReset,
        }
    }

    pub const fn profile() -> PeripheralProfile {
        PeripheralProfile {
            device_id: "virtio-blk-mmio",
            compatible: "virtio,mmio-blk-1.2",
            target_arch: TargetArch::Rv64gc,
            mmio_base: 0x1000_2000,
            mmio_size: 0x0000_1000,
            iommu_aperture_base: 0x8030_0000,
            iommu_aperture_size: 0x0010_0000,
            expected_minimal_states: 8,
        }
    }
}

impl Default for VirtioBlkOracle {
    fn default() -> Self {
        Self::new()
    }
}

impl MealyOracle<HwAction, HwResponse> for VirtioBlkOracle {
    fn reset(&mut self) {
        self.state = VirtioBlkState::PowerReset;
    }

    fn step(&mut self, input: HwAction) -> HwResponse {
        use HwAction::*;
        use HwResponse::*;
        use VirtioBlkState::*;

        if input == Reset {
            self.state = PowerReset;
            return ResetOk;
        }

        match self.state {
            FaultBarrier => match input {
                ReadStatus => StatusFaultBarrier,
                _ => FaultLatched,
            },
            FaultIommu => match input {
                ReadStatus => StatusFaultIommu,
                _ => FaultLatched,
            },
            _ => match input {
                BadUnfencedNotify => {
                    self.state = FaultBarrier;
                    FaultMissingBarrier
                }
                BadRogueDma => {
                    self.state = FaultIommu;
                    FaultRogueDma
                }
                _ => match (self.state, input) {
                    (PowerReset, SetAckDriver) => {
                        self.state = FeaturesNegotiated;
                        AckOk
                    }
                    (PowerReset, ReadStatus) => StatusReset,

                    // VirtIO 1.2 FEATURES_OK status verification readback
                    (FeaturesNegotiated, ReadStatus) => {
                        self.state = DriverReady;
                        StatusPollBusy
                    }

                    (DriverReady, LockIommu) => {
                        self.state = IommuLocked;
                        IommuLockedOk
                    }
                    (DriverReady, ReadStatus) => StatusInit,

                    (IommuLocked, SetQueueDesc) => {
                        self.state = BlkQueueArmed;
                        QueueArmedOk
                    }
                    (IommuLocked, ReadStatus) => StatusIommuReady,

                    (BlkQueueArmed, BarrierAndNotify) => {
                        self.state = BlkIrqPending;
                        DoorbellAccepted
                    }
                    (BlkQueueArmed, ReadStatus) => StatusArmed,

                    // Strict non-reentrant block IRQ: must AckIrqW1C before next BarrierAndNotify!
                    (BlkIrqPending, AckIrqW1C) => {
                        self.state = BlkQueueArmed;
                        IrqClearedW1C
                    }
                    (BlkIrqPending, ReadStatus) => StatusIrqPending,

                    _ => IllegalOrder,
                },
            },
        }
    }
}

// ============================================================================
// 5. Smmuv3VtdOracle (8 minimal states — ARM SMMUv3 / Intel VT-d 2-deep CMDQ)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Smmuv3VtdState {
    Disabled,
    RootTableArmed,
    ContextLocked,
    CmdqArmed,
    SyncPending1,
    SyncPending2,
    FaultBarrier,
    FaultIommu,
}

/// Stateful ARM `SMMUv3` / Intel `VT-d` hardware IOMMU command-queue & translation-fault twin
/// (exact 8-state minimal FSM with a 2-deep IOTLB `CMD_SYNC` drain pipeline).
///
/// Models `CR0.SMMUEN`/`GCMD.TE` (`SetAckDriver`) -> `STRTAB_BASE`/`RTADDR` stream/context lock
/// (`LockIommu`) -> `CMDQ_BASE`/`IQA` ring arm (`SetQueueDesc`) -> 2-deep `CMD_SYNC` doorbell
/// (`SyncPending1` <-> `SyncPending2`) whose identical 1-step outputs exercise multi-round
/// Interleaved Black-Box Checking (`BBC`) counterexample refinement!
#[derive(Clone, Debug)]
pub struct Smmuv3VtdOracle {
    state: Smmuv3VtdState,
}

impl Smmuv3VtdOracle {
    pub const fn new() -> Self {
        Self {
            state: Smmuv3VtdState::Disabled,
        }
    }

    pub const fn profile() -> PeripheralProfile {
        PeripheralProfile {
            device_id: "smmuv3-vtd-iommu",
            compatible: "arm,smmu-v3;intel,vt-d",
            target_arch: TargetArch::X86_64,
            mmio_base: 0xFED9_0000,
            mmio_size: 0x0001_0000,
            iommu_aperture_base: 0x2003_8000,
            iommu_aperture_size: 0x0000_8000,
            expected_minimal_states: 8,
        }
    }
}

impl Default for Smmuv3VtdOracle {
    fn default() -> Self {
        Self::new()
    }
}

impl MealyOracle<HwAction, HwResponse> for Smmuv3VtdOracle {
    fn reset(&mut self) {
        self.state = Smmuv3VtdState::Disabled;
    }

    fn step(&mut self, input: HwAction) -> HwResponse {
        use HwAction::*;
        use HwResponse::*;
        use Smmuv3VtdState::*;

        if input == Reset {
            self.state = Disabled;
            return ResetOk;
        }

        match self.state {
            FaultBarrier => match input {
                ReadStatus => StatusFaultBarrier,
                _ => FaultLatched,
            },
            FaultIommu => match input {
                ReadStatus => StatusFaultIommu,
                _ => FaultLatched,
            },
            _ => match input {
                BadUnfencedNotify => {
                    self.state = FaultBarrier;
                    FaultMissingBarrier
                }
                BadRogueDma => {
                    self.state = FaultIommu;
                    FaultRogueDma
                }
                _ => match (self.state, input) {
                    (Disabled, SetAckDriver) => {
                        self.state = RootTableArmed;
                        AckOk
                    }
                    (Disabled, ReadStatus) => StatusReset,

                    (RootTableArmed, LockIommu) => {
                        self.state = ContextLocked;
                        IommuLockedOk
                    }
                    (RootTableArmed, ReadStatus) => StatusInit,

                    (ContextLocked, SetQueueDesc) => {
                        self.state = CmdqArmed;
                        QueueArmedOk
                    }
                    (ContextLocked, ReadStatus) => StatusIommuReady,

                    (CmdqArmed, BarrierAndNotify) => {
                        self.state = SyncPending1;
                        DoorbellAccepted
                    }
                    (CmdqArmed, ReadStatus) => StatusArmed,

                    // 2-deep IOTLB CMD_SYNC pipeline: identical 1-step outputs across SyncPending1 & SyncPending2!
                    (SyncPending1, BarrierAndNotify) => {
                        self.state = SyncPending2;
                        DoorbellAccepted
                    }
                    (SyncPending1, AckIrqW1C) => {
                        self.state = CmdqArmed;
                        IrqClearedW1C
                    }
                    (SyncPending1, ReadStatus) => StatusIrqPending,

                    (SyncPending2, BarrierAndNotify) => DoorbellAccepted,
                    (SyncPending2, AckIrqW1C) => {
                        self.state = SyncPending1;
                        IrqClearedW1C
                    }
                    (SyncPending2, ReadStatus) => StatusIrqPending,

                    _ => IllegalOrder,
                },
            },
        }
    }
}

// ============================================================================
// 6. Buggy Hardware Device Mutants (4 Adversarial Twins Killed by Interleaved BBC)
// ============================================================================

/// Adversarial hardware device mutant classes constructively killed by Interleaved BBC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuggyMutantKind {
    /// Mutant 1 (`VirtIO-Net`): accepts `BadUnfencedNotify` in `QueueArmed` as `DoorbellAccepted`
    /// instead of latching `FaultBarrier`.
    MissingDmaFence,
    /// Mutant 2 (`VirtIO-Blk`): accepts re-entrant `BarrierAndNotify` while completion IRQ is
    /// still unmasked/pending (`BlkIrqPending`), violating non-reentrant block queue discipline.
    UnmaskedIrqReentrancy,
    /// Mutant 3 (`NVMe`): accepts `BarrierAndNotify` (`SQ0TDBL`) in `CtrlReady` BEFORE
    /// `LockIommu` (`VT-d`) and `SetQueueDesc` (`ASQ`), firing out-of-order DMA.
    OutOfOrderQueueDoorbell,
    /// Mutant 4 (`SMMUv3`/`VT-d`): bypasses `BadRogueDma` translation fault in `ContextLocked`
    /// (arming CMDQ instead of latching `FaultIommu`) AND lets `SetAckDriver` escape `FaultIommu`
    /// without a hardware `Reset`.
    RogueIommuFaultBypass,
}

impl BuggyMutantKind {
    pub const fn name(self) -> &'static str {
        match self {
            Self::MissingDmaFence => "Mutant01_MissingDmaFence_VirtioNet",
            Self::UnmaskedIrqReentrancy => "Mutant02_UnmaskedIrqReentrancy_VirtioBlk",
            Self::OutOfOrderQueueDoorbell => "Mutant03_OutOfOrderQueueDoorbell_Nvme",
            Self::RogueIommuFaultBypass => "Mutant04_RogueIommuFaultBypass_Smmuv3Vtd",
        }
    }
}

/// Stateful buggy device mutant implementing `MealyOracle<HwAction, HwResponse>` for BBC kill tests.
#[derive(Clone, Debug)]
pub struct BuggyDeviceMutant {
    kind: BuggyMutantKind,
    virtio_net: VirtioNetOracle,
    virtio_blk: VirtioBlkOracle,
    nvme: NvmeQueueOracle,
    smmu: Smmuv3VtdOracle,
}

impl BuggyDeviceMutant {
    pub const fn new(kind: BuggyMutantKind) -> Self {
        Self {
            kind,
            virtio_net: VirtioNetOracle::new(),
            virtio_blk: VirtioBlkOracle::new(),
            nvme: NvmeQueueOracle::new(),
            smmu: Smmuv3VtdOracle::new(),
        }
    }

    pub const fn kind(&self) -> BuggyMutantKind {
        self.kind
    }
}

impl MealyOracle<HwAction, HwResponse> for BuggyDeviceMutant {
    fn reset(&mut self) {
        self.virtio_net.reset();
        self.virtio_blk.reset();
        self.nvme.reset();
        self.smmu.reset();
    }

    fn step(&mut self, input: HwAction) -> HwResponse {
        match self.kind {
            BuggyMutantKind::MissingDmaFence => {
                if self.virtio_net.state == VirtioState::QueueArmed
                    && input == HwAction::BadUnfencedNotify
                {
                    // BUG: silently accepts unfenced doorbell without memory barrier!
                    self.virtio_net.state = VirtioState::IoIrqPending;
                    return HwResponse::DoorbellAccepted;
                }
                self.virtio_net.step(input)
            }
            BuggyMutantKind::UnmaskedIrqReentrancy => {
                if self.virtio_blk.state == VirtioBlkState::BlkIrqPending
                    && input == HwAction::BarrierAndNotify
                {
                    // BUG: accepts re-entrant doorbell while completion IRQ is unmasked!
                    return HwResponse::DoorbellAccepted;
                }
                self.virtio_blk.step(input)
            }
            BuggyMutantKind::OutOfOrderQueueDoorbell => {
                if self.nvme.state == NvmeState::CtrlReady && input == HwAction::BarrierAndNotify {
                    // BUG: accepts SQ0TDBL doorbell before VT-d IOMMU lock & ASQ setup!
                    self.nvme.state = NvmeState::SqActiveMsixPending;
                    return HwResponse::DoorbellAccepted;
                }
                self.nvme.step(input)
            }
            BuggyMutantKind::RogueIommuFaultBypass => {
                if self.smmu.state == Smmuv3VtdState::ContextLocked
                    && input == HwAction::BadRogueDma
                {
                    // BUG 1: fails to latch FaultIommu on rogue DMA address!
                    self.smmu.state = Smmuv3VtdState::CmdqArmed;
                    return HwResponse::QueueArmedOk;
                }
                if self.smmu.state == Smmuv3VtdState::FaultIommu
                    && input == HwAction::SetAckDriver
                {
                    // BUG 2: escapes FaultIommu latch without hardware Reset!
                    self.smmu.state = Smmuv3VtdState::RootTableArmed;
                    return HwResponse::AckOk;
                }
                self.smmu.step(input)
            }
        }
    }
}
