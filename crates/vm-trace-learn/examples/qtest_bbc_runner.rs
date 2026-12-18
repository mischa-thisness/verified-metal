//! Live Headless QEMU `qtest` Interleaved Black-Box Checking (`BBC`, `arXiv:2512.07434`)
//! Active $L^*$ Runner for Real QEMU Hardware Peripherals.
//!
//! Spawns real headless QEMU (`qemu-system-x86_64` & `qemu-system-riscv64` with `-S
//! -qtest stdio`), discovers PCI/MMIO BARs & capabilities, executes live register/DMA/IRQ
//! transactions inside `InterleavedBbcLearner` + `metal-smt` + `stage0-lrat-check`, emits
//! verified `HCD1` contracts, and tests unguarded raw QEMU fault detection.

use std::env;
use std::fs::{self, File};
use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;

use vm_trace_learn::{
    BbcConfig, InterleavedBbcLearner, LStarConfig, LearnHcdConfig, QemuQtestProcess,
    QtestDeviceKind, QtestHardwareOracle, Stage0GuardMode, learn_and_emit_hcd_bbc,
    verify_equivalence, verify_hcd1_binary,
};

fn qemu_version(bin: &str) -> String {
    Command::new(bin)
        .arg("--version")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.lines().next().map(|l| l.trim().to_string()))
        .unwrap_or_else(|| format!("{bin} (version unknown)"))
}

fn create_temp_disk(name: &str) -> PathBuf {
    let path = env::temp_dir().join(name);
    let f = File::create(&path).expect("create 1 MiB raw temp disk image");
    f.set_len(1024 * 1024).expect("set 1 MiB raw disk length");
    path
}

fn run_live_device(
    kind: QtestDeviceKind,
    qemu_bin: &str,
    qemu_args: &[String],
    bbc_cfg: BbcConfig,
    verify_walks: usize,
) {
    let t0 = Instant::now();
    let arg_refs: Vec<&str> = qemu_args.iter().map(|s| s.as_str()).collect();
    let proc = QemuQtestProcess::spawn(qemu_bin, &arg_refs)
        .unwrap_or_else(|e| panic!("failed to spawn {qemu_bin} for {}: {e}", kind.name()));

    let mut oracle = QtestHardwareOracle::new(proc, kind, Stage0GuardMode::Enforced)
        .unwrap_or_else(|e| panic!("failed to discover {} over live qtest: {e}", kind.name()));

    let dev = oracle.device().clone();
    let prof = oracle.profile();
    let mut hcd_cfg = LearnHcdConfig::from_profile(&prof);
    hcd_cfg.lstar = bbc_cfg.lstar.clone();

    let bundle = learn_and_emit_hcd_bbc(&mut oracle, &[], &hcd_cfg, &bbc_cfg);
    let (hcd1_states, hcd1_contract_crc) =
        verify_hcd1_binary(&bundle.hcd1_binary).expect("HCD1 binary must verify");

    let eq = verify_equivalence(
        &mut oracle,
        &bundle.hcd.machine,
        verify_walks,
        16,
        0x5154_4553_5400_0001u64 ^ (kind as u64),
    )
    .expect("learned HCD1 Mealy machine must match live QEMU with 0 mismatches");

    let stats = oracle.transport_stats();
    let dt = t0.elapsed().as_secs_f64();

    assert!(
        bundle.violations.is_empty(),
        "{}: expected 0 BBC violations under Stage-0 guard, got {:?}",
        kind.name(),
        bundle.violations
    );
    assert!(bundle.hcd.machine.is_minimal(), "{}: learned FSM must be minimal", kind.name());

    println!("=== LIVE QEMU QTEST BBC: {} ===", kind.name());
    println!("  qemu_bin:           {qemu_bin}");
    println!("  pci_slot:           {:?} (vid=0x{:04x}, did=0x{:04x})", dev.pci_slot, dev.vendor_id, dev.device_id);
    println!("  mmio_base:          0x{:x} (size 0x{:x})", dev.mmio_base, dev.mmio_size);
    println!("  iommu_aperture:     0x{:x} (size 0x{:x})", dev.iommu_aperture_base, dev.iommu_aperture_size);
    println!("  learned_states:     {} (minimal={})", bundle.hcd.machine.num_states(), bundle.hcd.machine.is_minimal());
    println!("  bbc_rounds:         {} (spurious_cex_refined={})", bundle.bbc_telemetry.lstar.rounds, bundle.bbc_telemetry.bbc_spurious_cex_refined);
    println!("  lstar_queries:      membership={}, equiv={}, w_method={}, random={}",
        bundle.bbc_telemetry.lstar.membership_queries,
        bundle.bbc_telemetry.lstar.equivalence_queries,
        bundle.bbc_telemetry.lstar.w_method_tests,
        bundle.bbc_telemetry.lstar.random_equiv_tests,
    );
    println!("  smt_bmc_proofs:     {}/{} UNSAT verified (lrat_steps={}, lrat_wire_bytes={})",
        bundle.bbc_telemetry.smt_unsat_proofs_verified,
        bundle.bbc_telemetry.smt_bmc_checks,
        bundle.bbc_telemetry.total_lrat_steps,
        bundle.bbc_telemetry.total_lrat_binary_bytes,
    );
    println!("  hcd1_envelope:      {} bytes, states={}, contract_crc32=0x{:08x}, hcd1_crc32=0x{:08x}",
        bundle.hcd1_binary.len(),
        hcd1_states,
        hcd1_contract_crc,
        bundle.hcd1_crc32,
    );
    println!("  conformance_walks:  {} traces / {} steps / {} mismatches",
        eq.traces_checked, eq.total_steps_checked, eq.mismatches,
    );
    println!("  qtest_wire_ops:     total_cmds={}, mmio_rd={}, mmio_wr={}, pio_rd={}, pio_wr={}, dma_wr={}, dma_rd={}, clock_steps={}, live_dma_completions={}",
        stats.commands_sent,
        stats.mmio_reads,
        stats.mmio_writes,
        stats.pio_reads,
        stats.pio_writes,
        stats.dma_mem_writes,
        stats.dma_mem_reads,
        stats.clock_steps,
        oracle.dma_completions_observed(),
    );
    println!("  elapsed_sec:        {dt:.3}s");
    for f in oracle.findings() {
        println!("  finding:            {f}");
    }
}

fn run_raw_unguarded_bug_hunt(kind: QtestDeviceKind, qemu_bin: &str, qemu_args: &[String]) {
    let arg_refs: Vec<&str> = qemu_args.iter().map(|s| s.as_str()).collect();
    let proc = QemuQtestProcess::spawn(qemu_bin, &arg_refs)
        .unwrap_or_else(|e| panic!("failed to spawn raw {qemu_bin}: {e}"));
    let mut oracle = QtestHardwareOracle::new(proc, kind, Stage0GuardMode::BypassedRawQemu)
        .unwrap_or_else(|e| panic!("failed to discover raw {}: {e}", kind.name()));

    let mut cfg = BbcConfig::default();
    cfg.lstar = LStarConfig {
        w_method_depth: 1,
        random_equiv_walks: 100,
        max_random_walk_len: 12,
        seed: 0xBAD0_0001,
        max_rounds: 16,
    };
    let res = InterleavedBbcLearner::new(cfg).learn_and_check(&mut oracle);
    println!("=== RAW UNGUARDED QEMU BBC BUG-HUNT: {} ===", kind.name());
    println!("  confirmed_violations: {}", res.violations.len());
    for v in &res.violations {
        let acts: Vec<&str> = v.witness_actions.iter().map(|a| a.as_str()).collect();
        let outs: Vec<&str> = v.actual_outputs.iter().map(|o| o.as_str()).collect();
        println!(
            "  KILLED_RAW_VIOLATION: prop={} round={} witness={:?} -> actual={:?}",
            v.property.as_str(),
            v.round,
            acts,
            outs
        );
    }
    assert!(
        !res.violations.is_empty(),
        "Expected BBC to detect unguarded Stage-0 bypass violation on raw live QEMU {}",
        kind.name()
    );
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut w_depth: usize = 1;
    let mut equiv_walks: usize = 200;
    let mut verify_walks: usize = 500;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--w-depth" if i + 1 < args.len() => {
                w_depth = args[i + 1].parse().unwrap_or(1);
                i += 2;
            }
            "--equiv-walks" if i + 1 < args.len() => {
                equiv_walks = args[i + 1].parse().unwrap_or(200);
                i += 2;
            }
            "--verify-walks" if i + 1 < args.len() => {
                verify_walks = args[i + 1].parse().unwrap_or(500);
                i += 2;
            }
            _ => i += 1,
        }
    }

    println!("QEMU x86_64:  {}", qemu_version("qemu-system-x86_64"));
    println!("QEMU riscv64: {}", qemu_version("qemu-system-riscv64"));
    println!("QTest BBC config: w_method_depth={w_depth}, equiv_walks={equiv_walks}, verify_walks={verify_walks}\n");

    let base_lstar = LStarConfig {
        w_method_depth: w_depth,
        random_equiv_walks: equiv_walks,
        max_random_walk_len: 16,
        seed: 0x5154_4553_5442_4243,
        max_rounds: 32,
    };

    let blk_disk = create_temp_disk("vm_qtest_virtio_blk.img");
    let nvme_disk = create_temp_disk("vm_qtest_nvme.img");

    // 1. Live QEMU x86_64 q35 + virtio-net-pci
    let vnet_args = vec![
        "-machine".into(), "q35".into(),
        "-m".into(), "128M".into(),
        "-nodefaults".into(),
        "-netdev".into(), "hubport,id=net0,hubid=0".into(),
        "-device".into(), "virtio-net-pci,netdev=net0,disable-legacy=on,disable-modern=off".into(),
    ];
    let mut vnet_bbc = BbcConfig::default();
    vnet_bbc.lstar = base_lstar.clone();
    run_live_device(QtestDeviceKind::VirtioNetPci, "qemu-system-x86_64", &vnet_args, vnet_bbc, verify_walks);

    // 2. Live QEMU x86_64 q35 + virtio-blk-pci (strict non-reentrant IRQ discipline)
    let vblk_args = vec![
        "-machine".into(), "q35".into(),
        "-m".into(), "128M".into(),
        "-nodefaults".into(),
        "-drive".into(), format!("file={},if=none,id=drv0,format=raw", blk_disk.display()),
        "-device".into(), "virtio-blk-pci,drive=drv0,disable-legacy=on,disable-modern=off".into(),
    ];
    let mut vblk_bbc = BbcConfig::strict_non_reentrant();
    vblk_bbc.lstar = base_lstar.clone();
    run_live_device(QtestDeviceKind::VirtioBlkPci, "qemu-system-x86_64", &vblk_args, vblk_bbc, verify_walks);

    // 3. Live QEMU x86_64 q35 + PCIe NVMe controller (real Admin Identify DMA!)
    let nvme_args = vec![
        "-machine".into(), "q35".into(),
        "-m".into(), "128M".into(),
        "-nodefaults".into(),
        "-drive".into(), format!("file={},if=none,id=nvme0,format=raw", nvme_disk.display()),
        "-device".into(), "nvme,drive=nvme0,serial=VMQTEST01".into(),
    ];
    let mut nvme_bbc = BbcConfig::default();
    nvme_bbc.lstar = base_lstar.clone();
    run_live_device(QtestDeviceKind::NvmePci, "qemu-system-x86_64", &nvme_args, nvme_bbc, verify_walks);

    // 4. Live QEMU riscv64 virt + virtio-blk-device (VirtIO-MMIO v2 live DMA + W1C InterruptACK!)
    let rv_blk_disk = create_temp_disk("vm_qtest_rv64_blk.img");
    let rv_vblk_args = vec![
        "-machine".into(), "virt".into(),
        "-m".into(), "128M".into(),
        "-nodefaults".into(),
        "-global".into(), "virtio-mmio.force-legacy=false".into(),
        "-drive".into(), format!("file={},if=none,id=rvdrv0,format=raw", rv_blk_disk.display()),
        "-device".into(), "virtio-blk-device,drive=rvdrv0".into(),
    ];
    let mut rv_vblk_bbc = BbcConfig::strict_non_reentrant();
    rv_vblk_bbc.lstar = base_lstar.clone();
    run_live_device(QtestDeviceKind::VirtioBlkMmioRv64, "qemu-system-riscv64", &rv_vblk_args, rv_vblk_bbc, verify_walks);

    // 5. Live QEMU riscv64 virt + virtio-net-device (VirtIO-MMIO v2 W1C InterruptACK + vm_running TX gate)
    let rv_vnet_args = vec![
        "-machine".into(), "virt".into(),
        "-m".into(), "128M".into(),
        "-nodefaults".into(),
        "-global".into(), "virtio-mmio.force-legacy=false".into(),
        "-netdev".into(), "hubport,id=net0,hubid=0".into(),
        "-device".into(), "virtio-net-device,netdev=net0".into(),
    ];
    let mut rv_bbc = BbcConfig::default();
    rv_bbc.lstar = base_lstar;
    run_live_device(QtestDeviceKind::VirtioNetMmioRv64, "qemu-system-riscv64", &rv_vnet_args, rv_bbc, verify_walks);

    // 6. Raw Unguarded QEMU Live Bug-Hunt (confirming BBC catches Stage-0 firewall bypass directly on live QEMU)
    run_raw_unguarded_bug_hunt(QtestDeviceKind::VirtioNetPci, "qemu-system-x86_64", &vnet_args);
    run_raw_unguarded_bug_hunt(QtestDeviceKind::VirtioBlkPci, "qemu-system-x86_64", &vblk_args);
    run_raw_unguarded_bug_hunt(QtestDeviceKind::NvmePci, "qemu-system-x86_64", &nvme_args);

    let _ = fs::remove_file(&blk_disk);
    let _ = fs::remove_file(&nvme_disk);
    let _ = fs::remove_file(&rv_blk_disk);
    println!("\nALL LIVE QEMU QTEST INTERLEAVED BBC RUNS COMPLETE: 5/5 HCD1 VERIFIED + 3/3 RAW VIOLATIONS CONFIRMED");
}
