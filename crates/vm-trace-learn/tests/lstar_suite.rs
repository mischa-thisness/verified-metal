use vm_trace_learn::{
    AppleDcpDartOracle, BbcConfig, BbcProperty, BuggyDeviceMutant, BuggyMutantKind, HwAction,
    HwResponse, InterleavedBbcLearner, LStarLearner, LearnHcdConfig, MealyOracle, NvmeQueueOracle,
    ObservationTable, Smmuv3VtdOracle, VirtioBlkOracle, VirtioNetOracle, classify_vmt_events,
    import_m1n1_hypervisor_log, import_qemu_mmio_log, learn_and_emit_hcd, learn_and_emit_hcd_bbc,
    verify_equivalence, verify_hcd1_binary,
};
use vmt_format::{
    FL_BARRIER_PRE, FL_IOMMU_MAP, FL_IRQ_PENDING, FL_WRITE, HcdRegisterClass, TargetArch,
    VMT_HEADER_SIZE, VmtError, VmtFileHeader, VmtView, decode_vmt, encode_vmt,
};

const SAMPLE_QEMU_VIRTIO_LOG: &str = r#"
# Realistic QEMU -d trace:virtio_mmio_*,memory_region_ops_* capture for VirtIO-Net MMIO
1042@1700000000.000100:virtio_mmio_write offset 0x70 value 0x0 size 4 barrier=post
1042@1700000000.000150:virtio_mmio_write offset 0x70 value 0x3 size 4 barrier=post
1042@1700000000.000210:virtio_mmio_read offset 0x70 value 0x1 size 4
1042@1700000000.000260:virtio_mmio_read offset 0x70 value 0x3 size 4
1042@1700000000.000340:memory_region_ops_write cpu 0 mr 0x55a01000 addr 0xfed90000 value 0x80200003 size 8 name 'intel-iommu'
1042@1700000000.000420:virtio_mmio_write offset 0x80 value 0x80201000 size 8 barrier=post
1042@1700000000.000500:barrier fence
1042@1700000000.000510:virtio_mmio_write offset 0x50 value 0x1 size 4
1042@1700000000.000600:barrier fence
1042@1700000000.000610:virtio_mmio_write offset 0x50 value 0x2 size 4
1042@1700000000.000720:memory_region_ops_read cpu 0 mr 0x55a02000 addr 0x60 value 0x1 size 4 name 'virtio-mmio' irq 32
1042@1700000000.000760:memory_region_ops_write cpu 0 mr 0x55a02000 addr 0x60 value 0x1 size 4 name 'virtio-mmio' barrier=post
"#;

const SAMPLE_QEMU_NVME_LOG: &str = r#"
# Realistic QEMU -d trace:pci_nvme_mmio_* + VT-d capture
2048@1700000001.000100:pci_nvme_mmio_write addr 0x14 data 0x460001 size 4 barrier=post
2048@1700000001.000180:pci_nvme_mmio_read addr 0x1c data 0x0 size 4
2048@1700000001.000240:pci_nvme_mmio_read addr 0x1c data 0x1 size 4
2048@1700000001.000320:vtd_inv_desc addr 0xfed91000 value 0x80200003 size 8
2048@1700000001.000400:pci_nvme_mmio_write addr 0x28 data 0x80202000 size 8 barrier=post
2048@1700000001.000500:barrier sfence
2048@1700000001.000510:pci_nvme_mmio_doorbell_sq sqid 0 new_tail 1
2048@1700000001.000600:barrier sfence
2048@1700000001.000610:pci_nvme_mmio_doorbell_sq sqid 0 new_tail 2
2048@1700000001.000700:pci_nvme_irq_msix vector 48
2048@1700000001.000720:pci_nvme_mmio_read addr 0x0c data 0x1 size 4
2048@1700000001.000760:pci_nvme_mmio_write addr 0x0c data 0x1 size 4 barrier=post
"#;

const SAMPLE_M1N1_DCP_DART_LOG: &str = r#"
# Realistic Asahi Linux m1n1 EL2 hypervisor trace for Apple Silicon DCP + DART + AIC2
[   0.001234] W.4 0x231c00000 = 0x00000001 barrier=post
[   0.001400] R.4 0x231c00008 -> 0x00000000
[   0.001500] R.4 0x231c00008 -> 0x00000001
[   0.002100] DART map iova=0x80200000 pa=0x80200000 size=0x100000
[   0.002500] W.8 0x231c00040 = 0x80201000 barrier=post
[   0.003000] BARRIER dsb sy
[   0.003010] W.4 0x231c00080 = 0x00000001
[   0.003500] BARRIER dsb sy
[   0.003510] W.4 0x231c00080 = 0x00000002
[   0.004000] AIC2 IRQ 412
[   0.004020] R.4 0x231c00014 -> 0x00000005
[   0.004080] W.4 0x231c00014 = 0x00000005 barrier=post
"#;

fn assert_balanced_smtlib(smt: &str) {
    assert!(smt.contains("(set-logic QF_ABV)"), "must declare QF_ABV");
    assert!(smt.contains("(check-sat)"), "must end with check-sat");
    assert!(
        smt.contains("(Array (_ BitVec 64) Bool)"),
        "must declare QF_ABV array sort"
    );
    assert!(
        smt.contains("(select iommu_allow dma_ptr)"),
        "must enforce QF_ABV array select guard"
    );
    assert!(
        smt.contains("ACT_BadUnfencedNotify"),
        "must encode BadUnfencedNotify symbol"
    );
    assert!(
        smt.contains("ACT_BadRogueDma"),
        "must encode BadRogueDma symbol"
    );
    assert!(
        smt.contains("learned_fault_step"),
        "must emit learned fault transition relation"
    );

    let mut depth: i32 = 0;
    for line in smt.lines() {
        let code = line.split(';').next().unwrap_or("");
        for ch in code.chars() {
            if ch == '(' {
                depth += 1;
            } else if ch == ')' {
                depth -= 1;
                assert!(depth >= 0, "unexpected ')' in SMT-LIB2:\n{}", smt);
            }
        }
    }
    assert_eq!(depth, 0, "unclosed '(' in SMT-LIB2:\n{}", smt);
}

#[test]
fn lstar_learns_exact_minimal_virtio_net_fsm_with_zero_equivalence_mismatches() {
    let mut oracle = VirtioNetOracle::new();
    let learner = LStarLearner::with_defaults();
    let result = learner.learn(&mut oracle, HwAction::all());

    assert_eq!(
        result.machine.num_states(),
        VirtioNetOracle::profile().expected_minimal_states
    );
    assert!(
        result.machine.is_minimal(),
        "learned VirtioNet FSM must be strictly minimal"
    );
    assert!(result.telemetry.membership_queries > 0);
    assert!(result.telemetry.equivalence_queries >= 1);
    assert_eq!(result.telemetry.learned_states, 7);

    // 1,500 independent randomized equivalence walks -> 0 mismatches
    let report = verify_equivalence(&mut oracle, &result.machine, 1_500, 32, 0xA11CE_0001)
        .expect("VirtioNet learned FSM must have 0 equivalence mismatches");
    assert_eq!(report.traces_checked, 1_500);
    assert_eq!(report.mismatches, 0);
    println!("[VirtioNetOracle] telemetry={:?} equiv={:?}", result.telemetry, report);

    // Verify canonical VirtIO operational path and fault trapping
    let good_seq = [
        HwAction::SetAckDriver,
        HwAction::LockIommu,
        HwAction::SetQueueDesc,
        HwAction::BarrierAndNotify,
        HwAction::ReadStatus,
        HwAction::AckIrqW1C,
        HwAction::ReadStatus,
    ];
    assert_eq!(result.machine.run(&good_seq), oracle.query(&good_seq));
    assert_eq!(
        result.machine.run(&good_seq),
        vec![
            HwResponse::AckOk,
            HwResponse::IommuLockedOk,
            HwResponse::QueueArmedOk,
            HwResponse::DoorbellAccepted,
            HwResponse::StatusIrqPending,
            HwResponse::IrqClearedW1C,
            HwResponse::StatusArmed,
        ]
    );
}

#[test]
fn lstar_learns_exact_minimal_nvme_queue_fsm_with_csts_poll_convergence() {
    let mut oracle = NvmeQueueOracle::new();
    let learner = LStarLearner::with_defaults();
    let result = learner.learn(&mut oracle, HwAction::all());

    assert_eq!(
        result.machine.num_states(),
        NvmeQueueOracle::profile().expected_minimal_states
    );
    assert!(
        result.machine.is_minimal(),
        "learned NVMe FSM must be strictly minimal"
    );
    assert_eq!(result.telemetry.learned_states, 8);

    // Verify NVMe CC.EN -> CSTS.RDY poll convergence -> VT-d lock -> ASQ -> SQ0TDBL -> MSI-X W1C
    let nvme_seq = [
        HwAction::SetAckDriver,     // CC.EN = 1 -> CtrlEnabling
        HwAction::LockIommu,        // Premature VT-d before CSTS.RDY -> IllegalOrder
        HwAction::ReadStatus,       // Poll CSTS.RDY -> StatusPollBusy -> CtrlReady
        HwAction::LockIommu,        // VT-d lock -> VtdLocked
        HwAction::SetQueueDesc,     // ASQ base -> AsqArmed
        HwAction::BarrierAndNotify, // sfence + SQ0TDBL -> SqActiveMsixPending
        HwAction::AckIrqW1C,        // MSI-X W1C -> AsqArmed
    ];
    assert_eq!(result.machine.run(&nvme_seq), oracle.query(&nvme_seq));
    assert_eq!(
        result.machine.run(&nvme_seq),
        vec![
            HwResponse::AckOk,
            HwResponse::IllegalOrder,
            HwResponse::StatusPollBusy,
            HwResponse::IommuLockedOk,
            HwResponse::QueueArmedOk,
            HwResponse::DoorbellAccepted,
            HwResponse::IrqClearedW1C,
        ]
    );

    // 1,500 independent randomized equivalence walks -> 0 mismatches
    let report = verify_equivalence(&mut oracle, &result.machine, 1_500, 32, 0xB0B_0002)
        .expect("NvmeQueue learned FSM must have 0 equivalence mismatches");
    assert_eq!(report.traces_checked, 1_500);
    assert_eq!(report.mismatches, 0);
    println!("[NvmeQueueOracle] telemetry={:?} equiv={:?}", result.telemetry, report);
}

#[test]
fn lstar_learns_exact_minimal_apple_dcp_dart_fsm_via_multi_round_counterexample_refinement() {
    let mut oracle = AppleDcpDartOracle::new();
    let learner = LStarLearner::with_defaults();
    let result = learner.learn(&mut oracle, HwAction::all());

    assert_eq!(
        result.machine.num_states(),
        AppleDcpDartOracle::profile().expected_minimal_states
    );
    assert!(
        result.machine.is_minimal(),
        "learned Apple DCP/DART FSM must be strictly minimal"
    );
    assert_eq!(result.telemetry.learned_states, 8);

    // FrameActive1 and FrameActive2 have identical 1-step outputs across all 9 actions,
    // proving L* genuinely needed >= 2 rounds + equivalence counterexample decomposition!
    assert!(
        result.telemetry.rounds >= 2,
        "expected >= 2 L* rounds to split FrameActive1/FrameActive2, got {}",
        result.telemetry.rounds
    );
    assert!(
        result.telemetry.counterexamples_processed >= 1,
        "expected >= 1 equivalence counterexample processed, got {}",
        result.telemetry.counterexamples_processed
    );
    assert!(
        result.telemetry.table_suffixes > HwAction::all().len(),
        "expected Rivest-Schapire to add multi-symbol distinguishing suffix into E"
    );

    // Verify 2-deep double-buffered swapchain drain semantics
    let swapchain_seq = [
        HwAction::SetAckDriver,
        HwAction::LockIommu,
        HwAction::SetQueueDesc,
        HwAction::BarrierAndNotify, // FrameActive1
        HwAction::BarrierAndNotify, // FrameActive2
        HwAction::AckIrqW1C,        // drains to FrameActive1
        HwAction::ReadStatus,       // still StatusIrqPending!
        HwAction::AckIrqW1C,        // drains to ScanoutArmed
        HwAction::ReadStatus,       // now StatusArmed!
    ];
    assert_eq!(
        result.machine.run(&swapchain_seq),
        oracle.query(&swapchain_seq)
    );
    assert_eq!(
        result.machine.run(&swapchain_seq),
        vec![
            HwResponse::AckOk,
            HwResponse::IommuLockedOk,
            HwResponse::QueueArmedOk,
            HwResponse::DoorbellAccepted,
            HwResponse::DoorbellAccepted,
            HwResponse::IrqClearedW1C,
            HwResponse::StatusIrqPending,
            HwResponse::IrqClearedW1C,
            HwResponse::StatusArmed,
        ]
    );

    // 1,500 independent randomized equivalence walks -> 0 mismatches
    let report = verify_equivalence(&mut oracle, &result.machine, 1_500, 32, 0xCAFE_0003)
        .expect("AppleDcpDart learned FSM must have 0 equivalence mismatches");
    assert_eq!(report.traces_checked, 1_500);
    assert_eq!(report.mismatches, 0);
    println!("[AppleDcpDartOracle] telemetry={:?} equiv={:?}", result.telemetry, report);
}

#[test]
fn observation_table_explicitly_detects_and_resolves_inconsistency() {
    let mut oracle = AppleDcpDartOracle::new();
    let mut table = ObservationTable::new(HwAction::all());

    // Insert access paths for FrameActive1 and FrameActive2 into S while E only has 1-step suffixes.
    let frame1 = vec![
        HwAction::SetAckDriver,
        HwAction::LockIommu,
        HwAction::SetQueueDesc,
        HwAction::BarrierAndNotify,
    ];
    let frame2 = vec![
        HwAction::SetAckDriver,
        HwAction::LockIommu,
        HwAction::SetQueueDesc,
        HwAction::BarrierAndNotify,
        HwAction::BarrierAndNotify,
    ];
    table.add_prefix(frame1.clone());
    table.add_prefix(frame2.clone());

    // Their 1-step rows are identical!
    assert_eq!(table.row(&mut oracle, &frame1), table.row(&mut oracle, &frame2));

    // Consistency check MUST discover a length-2 distinguishing suffix a·e!
    let witness = table
        .find_inconsistency(&mut oracle)
        .expect("FrameActive1 and FrameActive2 with identical 1-step rows must trigger inconsistency");
    assert!(witness.len() >= 2);
    table.add_suffix(witness);

    // After adding the distinguishing suffix, their rows are strictly separated!
    assert_ne!(table.row(&mut oracle, &frame1), table.row(&mut oracle, &frame2));
}

#[test]
fn learned_hcd_contracts_capture_barrier_and_dma_faults_and_export_qfabv_smtlib() {
    // 1. VirtIO-Net
    let virtio_prof = VirtioNetOracle::profile();
    let virtio_events = import_qemu_mmio_log(
        SAMPLE_QEMU_VIRTIO_LOG,
        virtio_prof.mmio_base,
        virtio_prof.iommu_aperture_base,
    );
    let mut virtio_oracle = VirtioNetOracle::new();
    let virtio_cfg = LearnHcdConfig::from_profile(&virtio_prof);
    let virtio_bundle = learn_and_emit_hcd(&mut virtio_oracle, &virtio_events, &virtio_cfg);

    // 2. NVMe Queue
    let nvme_prof = NvmeQueueOracle::profile();
    let nvme_events = import_qemu_mmio_log(
        SAMPLE_QEMU_NVME_LOG,
        nvme_prof.mmio_base,
        nvme_prof.iommu_aperture_base,
    );
    let mut nvme_oracle = NvmeQueueOracle::new();
    let nvme_cfg = LearnHcdConfig::from_profile(&nvme_prof);
    let nvme_bundle = learn_and_emit_hcd(&mut nvme_oracle, &nvme_events, &nvme_cfg);

    // 3. Apple Silicon DCP + DART
    let dcp_prof = AppleDcpDartOracle::profile();
    let dcp_events = import_m1n1_hypervisor_log(
        SAMPLE_M1N1_DCP_DART_LOG,
        dcp_prof.mmio_base,
        dcp_prof.iommu_aperture_base,
    );
    let mut dcp_oracle = AppleDcpDartOracle::new();
    let dcp_cfg = LearnHcdConfig::from_profile(&dcp_prof);
    let dcp_bundle = learn_and_emit_hcd(&mut dcp_oracle, &dcp_events, &dcp_cfg);

    for (name, bundle, expected_states) in [
        ("VirtioNet", &virtio_bundle, 7u32),
        ("NvmeQueue", &nvme_bundle, 8u32),
        ("AppleDcpDart", &dcp_bundle, 8u32),
    ] {
        assert_eq!(bundle.contract.state_count, expected_states, "{name} state count");
        assert!(bundle.contract.contract_crc32 != 0, "{name} CRC32");
        assert_eq!(
            bundle.passive_analysis.barrier_violations, 0,
            "{name} clean trace should have 0 passive barrier violations"
        );
        assert_eq!(
            bundle.passive_analysis.iommu_violations, 0,
            "{name} clean trace should have 0 passive IOMMU violations"
        );

        // Must classify DMA_RING_BASE, DOORBELL, W1C_IRQ, and IOMMU_CTRL registers
        let classes: Vec<HcdRegisterClass> = bundle
            .contract
            .registers
            .iter()
            .map(|r| r.class)
            .collect();
        assert!(
            classes.contains(&HcdRegisterClass::DmaRingBase),
            "{name} missing DMA_RING_BASE"
        );
        assert!(
            classes.contains(&HcdRegisterClass::Doorbell),
            "{name} missing DOORBELL"
        );
        assert!(
            classes.contains(&HcdRegisterClass::W1cIrq),
            "{name} missing W1C_IRQ"
        );
        assert!(
            classes.contains(&HcdRegisterClass::IommuCtrl),
            "{name} missing IOMMU_CTRL"
        );

        // Must explicitly capture fault transitions on BadUnfencedNotify and BadRogueDma
        let fault_state_ids: Vec<u32> = bundle
            .contract
            .states
            .iter()
            .filter(|s| s.is_fault)
            .map(|s| s.id)
            .collect();
        assert_eq!(
            fault_state_ids.len(),
            2,
            "{name} must distinguish FaultBarrier and FaultIommu states"
        );

        let unfenced_transitions: Vec<_> = bundle
            .contract
            .transitions
            .iter()
            .filter(|t| t.input_symbol == "BadUnfencedNotify")
            .collect();
        assert_eq!(unfenced_transitions.len(), expected_states as usize);
        for tr in unfenced_transitions {
            assert!(
                tr.is_fault && fault_state_ids.contains(&tr.to_state),
                "{name}: BadUnfencedNotify must trap to a fault state: {:?}",
                tr
            );
        }

        let rogue_dma_transitions: Vec<_> = bundle
            .contract
            .transitions
            .iter()
            .filter(|t| t.input_symbol == "BadRogueDma")
            .collect();
        assert_eq!(rogue_dma_transitions.len(), expected_states as usize);
        for tr in rogue_dma_transitions {
            assert!(
                tr.is_fault && fault_state_ids.contains(&tr.to_state),
                "{name}: BadRogueDma must trap to a fault state: {:?}",
                tr
            );
        }

        // Fault states cannot escape without explicit Reset
        for tr in &bundle.contract.transitions {
            if fault_state_ids.contains(&tr.from_state) && tr.input_symbol != "Reset" {
                assert!(
                    fault_state_ids.contains(&tr.to_state),
                    "{name}: fault state escaped on {}: {:?}",
                    tr.input_symbol,
                    tr
                );
            }
        }

        // Validate deterministic TOML, JSON, and balanced QF_ABV SMT-LIB2
        assert!(bundle.toml.contains("[contract]"));
        assert!(bundle.toml.contains("BadUnfencedNotify"));
        assert!(bundle.toml.contains("BadRogueDma"));
        assert!(bundle.json.starts_with('{') && bundle.json.trim_end().ends_with('}'));
        assert_balanced_smtlib(&bundle.smtlib);
    }

    // Determinism check: learning twice yields bit-for-bit identical contract & SMT-LIB2
    let mut dcp_oracle_2 = AppleDcpDartOracle::new();
    let dcp_bundle_2 = learn_and_emit_hcd(&mut dcp_oracle_2, &dcp_events, &dcp_cfg);
    assert_eq!(dcp_bundle.contract.contract_crc32, dcp_bundle_2.contract.contract_crc32);
    assert_eq!(dcp_bundle.toml, dcp_bundle_2.toml);
    assert_eq!(dcp_bundle.json, dcp_bundle_2.json);
    assert_eq!(dcp_bundle.smtlib, dcp_bundle_2.smtlib);
}

#[test]
fn qemu_and_m1n1_importers_round_trip_vmt_binary_and_reject_corrupted_crc() {
    // 1. QEMU VirtIO trace import + binary .vmt round-trip
    let qemu_events = import_qemu_mmio_log(SAMPLE_QEMU_VIRTIO_LOG, 0x1000_1000, 0x8020_0000);
    assert_eq!(qemu_events.len(), 10);
    assert!(qemu_events[0].is_write());
    assert_eq!(qemu_events[0].phys_addr, 0x1000_1070);
    assert!(qemu_events.iter().any(|e| (e.flags & FL_IOMMU_MAP) != 0));
    assert!(qemu_events.iter().any(|e| (e.flags & FL_BARRIER_PRE) != 0));
    assert!(qemu_events
        .iter()
        .any(|e| (e.flags & FL_IRQ_PENDING) != 0 && e.irq_vec == 32));

    let qemu_hdr = VmtFileHeader::new(TargetArch::Rv64gc, 0x1000_1000, 0x8020_0000);
    let qemu_bin = encode_vmt(qemu_hdr, &qemu_events).expect("encode QEMU .vmt");
    assert_eq!(qemu_bin.len(), VMT_HEADER_SIZE + qemu_events.len() * 32);

    let (dec_hdr, dec_events) = decode_vmt(&qemu_bin).expect("decode QEMU .vmt");
    assert_eq!(dec_hdr.arch(), Ok(TargetArch::Rv64gc));
    assert_eq!(dec_hdr.event_count as usize, qemu_events.len());
    assert_eq!(dec_events, qemu_events);

    let view = VmtView::parse(&qemu_bin).expect("zero-copy VmtView");
    assert_eq!(view.len(), qemu_events.len());
    assert_eq!(view.iter().collect::<Vec<_>>(), qemu_events);

    // Corrupt a payload byte -> CRC32 check MUST fail
    let mut bad_crc = qemu_bin.clone();
    bad_crc[VMT_HEADER_SIZE + 12] ^= 0x80;
    assert!(matches!(
        decode_vmt(&bad_crc),
        Err(VmtError::CrcMismatch { .. })
    ));

    // Corrupt header CRC field -> CRC32 check MUST fail
    let mut bad_hdr_crc = qemu_bin.clone();
    bad_hdr_crc[12] ^= 0x01;
    assert!(matches!(
        decode_vmt(&bad_hdr_crc),
        Err(VmtError::CrcMismatch { .. })
    ));

    // 2. Apple Silicon m1n1 hypervisor trace import + binary .vmt round-trip
    let m1n1_events = import_m1n1_hypervisor_log(SAMPLE_M1N1_DCP_DART_LOG, 0x2_31C0_0000, 0x8020_0000);
    assert_eq!(m1n1_events.len(), 9);
    assert_eq!(m1n1_events[0].timestamp_ns, 1_234_000);
    assert_eq!(m1n1_events[0].phys_addr, 0x2_31C0_0000);
    assert_eq!(m1n1_events[0].value, 1);
    assert_eq!(m1n1_events[0].access_width_bytes(), 4);
    assert!((m1n1_events[0].flags & FL_WRITE) != 0);

    // DART map record
    assert_eq!(m1n1_events[3].phys_addr, 0x8020_0000);
    assert!((m1n1_events[3].flags & FL_IOMMU_MAP) != 0);

    // 8-byte scanout DMA base write
    assert_eq!(m1n1_events[4].phys_addr, 0x2_31C0_0040);
    assert_eq!(m1n1_events[4].value, 0x8020_1000);
    assert_eq!(m1n1_events[4].access_width_bytes(), 8);

    // Doorbell preceded by `BARRIER dsb sy`
    assert_eq!(m1n1_events[5].phys_addr, 0x2_31C0_0080);
    assert!((m1n1_events[5].flags & FL_BARRIER_PRE) != 0);

    // AIC2 IRQ 412 latched onto subsequent status read
    assert_eq!(m1n1_events[7].phys_addr, 0x2_31C0_0014);
    assert!((m1n1_events[7].flags & FL_IRQ_PENDING) != 0);
    assert_eq!(m1n1_events[7].irq_vec, 412);

    let m1n1_hdr = VmtFileHeader::new(TargetArch::AArch64, 0x2_31C0_0000, 0x8020_0000);
    let m1n1_bin = encode_vmt(m1n1_hdr, &m1n1_events).expect("encode m1n1 .vmt");
    let (dec_m1n1_hdr, dec_m1n1_events) = decode_vmt(&m1n1_bin).expect("decode m1n1 .vmt");
    assert_eq!(dec_m1n1_hdr.arch(), Ok(TargetArch::AArch64));
    assert_eq!(dec_m1n1_events, m1n1_events);

    // Passive fault detection check: injecting an unfenced doorbell & rogue DMA in m1n1 log
    let faulty_m1n1 = r#"
[   0.001000] W.4 0x231c00000 = 0x00000001
[   0.002000] DART map iova=0x80200000 pa=0x80200000 size=0x100000
[   0.002500] W.8 0x231c00040 = 0x80000000
[   0.003000] W.4 0x231c00080 = 0x00000001
[   0.003500] W.4 0x231c00080 = 0x00000002
"#;
    let faulty_events = import_m1n1_hypervisor_log(faulty_m1n1, 0x2_31C0_0000, 0x8020_0000);
    let faulty_analysis = classify_vmt_events(&faulty_events, 0x2_31C0_0000, 0x8020_0000, 0x10_0000);
    assert!(
        faulty_analysis.barrier_violations >= 2,
        "unfenced doorbell writes must trigger passive barrier violations"
    );
    assert!(
        faulty_analysis.iommu_violations >= 1,
        "Stage-0 RAM DMA alias must trigger passive IOMMU violation"
    );
}

#[test]
fn interleaved_bbc_active_lstar_learns_all_four_device_twins_with_lrat_proofs_and_hcd1() {
    // 1. VirtIO-Net (7 minimal states)
    let mut vnet = VirtioNetOracle::new();
    let vnet_prof = VirtioNetOracle::profile();
    let vnet_res = learn_and_emit_hcd_bbc(
        &mut vnet,
        &[],
        &LearnHcdConfig::from_profile(&vnet_prof),
        &BbcConfig::default(),
    );
    assert_eq!(vnet_res.hcd.machine.num_states(), 7);
    assert!(vnet_res.hcd.machine.is_minimal());
    assert!(vnet_res.violations.is_empty());
    assert!(vnet_res.bbc_telemetry.smt_unsat_proofs_verified >= 4);
    assert!(vnet_res.bbc_telemetry.total_lrat_steps > 0);
    assert_eq!(
        verify_hcd1_binary(&vnet_res.hcd1_binary).expect("HCD1 binary verify"),
        (7, vnet_res.hcd.contract.contract_crc32)
    );
    verify_equivalence(&mut vnet, &vnet_res.hcd.machine, 2_000, 28, 0xBBC0_0001)
        .expect("VirtIO-Net BBC conformance 0 mismatches");

    // 2. VirtIO-Blk (8 minimal states, strict non-reentrant block IRQ discipline)
    let mut vblk = VirtioBlkOracle::new();
    let vblk_prof = VirtioBlkOracle::profile();
    let vblk_res = learn_and_emit_hcd_bbc(
        &mut vblk,
        &[],
        &LearnHcdConfig::from_profile(&vblk_prof),
        &BbcConfig::strict_non_reentrant(),
    );
    assert_eq!(vblk_res.hcd.machine.num_states(), 8);
    assert!(vblk_res.hcd.machine.is_minimal());
    assert!(vblk_res.violations.is_empty());
    assert!(vblk_res.bbc_telemetry.smt_unsat_proofs_verified >= 5);
    assert_eq!(
        verify_hcd1_binary(&vblk_res.hcd1_binary).expect("VirtIO-Blk HCD1 verify"),
        (8, vblk_res.hcd.contract.contract_crc32)
    );
    verify_equivalence(&mut vblk, &vblk_res.hcd.machine, 2_000, 28, 0xBBC0_0002)
        .expect("VirtIO-Blk BBC conformance 0 mismatches");

    // 3. NVMe Queue (8 minimal states, CC.EN -> CSTS.RDY poll convergence)
    let mut nvme = NvmeQueueOracle::new();
    let nvme_prof = NvmeQueueOracle::profile();
    let nvme_res = learn_and_emit_hcd_bbc(
        &mut nvme,
        &[],
        &LearnHcdConfig::from_profile(&nvme_prof),
        &BbcConfig::default(),
    );
    assert_eq!(nvme_res.hcd.machine.num_states(), 8);
    assert!(nvme_res.hcd.machine.is_minimal());
    assert!(nvme_res.violations.is_empty());
    assert!(nvme_res.bbc_telemetry.smt_unsat_proofs_verified >= 4);
    assert_eq!(
        verify_hcd1_binary(&nvme_res.hcd1_binary).expect("NVMe HCD1 verify"),
        (8, nvme_res.hcd.contract.contract_crc32)
    );
    verify_equivalence(&mut nvme, &nvme_res.hcd.machine, 2_000, 28, 0xBBC0_0003)
        .expect("NVMe BBC conformance 0 mismatches");

    // 4. SMMUv3 / VT-d (8 minimal states, 2-deep CMD_SYNC pipeline):
    //    MUST trigger genuine Interleaved BBC spurious-SMT-counterexample refinement in Round 1!
    let mut smmu = Smmuv3VtdOracle::new();
    let smmu_prof = Smmuv3VtdOracle::profile();
    let smmu_res = learn_and_emit_hcd_bbc(
        &mut smmu,
        &[],
        &LearnHcdConfig::from_profile(&smmu_prof),
        &BbcConfig::two_deep_pipeline(),
    );
    assert_eq!(smmu_res.hcd.machine.num_states(), 8);
    assert!(smmu_res.hcd.machine.is_minimal());
    assert!(smmu_res.violations.is_empty());
    assert!(
        smmu_res.bbc_telemetry.bbc_spurious_cex_refined >= 1,
        "SMMUv3/VT-d 2-deep CMD_SYNC must trigger >= 1 spurious metal-smt counterexample refinement directly inside L* loop!"
    );
    assert!(smmu_res.bbc_telemetry.lstar.rounds >= 2);
    assert!(smmu_res.bbc_telemetry.smt_unsat_proofs_verified >= 5);
    assert_eq!(
        verify_hcd1_binary(&smmu_res.hcd1_binary).expect("SMMUv3/VT-d HCD1 verify"),
        (8, smmu_res.hcd.contract.contract_crc32)
    );
    verify_equivalence(&mut smmu, &smmu_res.hcd.machine, 2_000, 28, 0xBBC0_0004)
        .expect("SMMUv3/VT-d BBC conformance 0 mismatches");
}

#[test]
fn interleaved_bbc_constructively_kills_all_four_buggy_hardware_device_mutants() {
    let cases = [
        (
            BuggyMutantKind::MissingDmaFence,
            BbcConfig::default(),
            BbcProperty::NoUnfencedDoorbellAcceptance,
        ),
        (
            BuggyMutantKind::UnmaskedIrqReentrancy,
            BbcConfig::strict_non_reentrant(),
            BbcProperty::NoUnmaskedIrqReentrancy,
        ),
        (
            BuggyMutantKind::OutOfOrderQueueDoorbell,
            BbcConfig::default(),
            BbcProperty::NoPrematureDoorbellBeforeIommuAndQueue,
        ),
        (
            BuggyMutantKind::RogueIommuFaultBypass,
            BbcConfig::default(),
            BbcProperty::NoRogueDmaBypass,
        ),
    ];

    let mut killed = 0usize;
    for (kind, mut cfg, expected_prop) in cases {
        cfg.stop_on_confirmed_bug = false;
        let learner = InterleavedBbcLearner::new(cfg);
        let mut mutant = BuggyDeviceMutant::new(kind);
        let res = learner.learn_and_check(&mut mutant);

        let matching = res
            .violations
            .iter()
            .find(|v| v.property == expected_prop)
            .unwrap_or_else(|| {
                panic!(
                    "Interleaved BBC failed to kill {} via {:?}",
                    kind.name(),
                    expected_prop
                )
            });

        // Independently replay the SMT-synthesized witness on the real black-box mutant!
        let replay = mutant.query(&matching.witness_actions);
        assert_eq!(
            replay,
            matching.actual_outputs,
            "replayed witness on {} must reproduce confirmed bug outputs exactly",
            kind.name()
        );
        assert!(!matching.witness_actions.is_empty());
        killed += 1;
    }

    assert_eq!(killed, 4, "all 4/4 buggy hardware device mutants MUST be constructively killed");
}
