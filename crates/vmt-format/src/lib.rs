#![no_std]

//! `vmt-format` — Clean-room `#![no_std]` canonical binary **`.vmt` v1** hypervisor
//! trace format codec and **`.hcd` (Hardware Contract Descriptor)** data model with
//! deterministic TOML, JSON, and `QF_ABV` SMT-LIB2 assertion exporters.
//!
//! Zero external crates. Compiles cleanly both natively and on `wasm32-unknown-unknown`
//! (both with default `std` and with `--no-default-features`).

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod crc32;
pub mod vmt;

#[cfg(feature = "alloc")]
pub mod hcd;

pub use crate::crc32::{Crc32Hasher, crc32_ieee};
pub use crate::vmt::{
    ARCH_AARCH64, ARCH_RV64GC, ARCH_X86_64, FL_BARRIER_POST, FL_BARRIER_PRE, FL_IOMMU_MAP,
    FL_IRQ_PENDING, FL_WIDTH_1, FL_WIDTH_2, FL_WIDTH_4, FL_WIDTH_8, FL_WIDTH_MASK, FL_WIDTH_SHIFT,
    FL_WRITE, TargetArch, VMT_EVENT_SIZE, VMT_HEADER_SIZE, VMT_MAGIC, VMT_VERSION, VmtError,
    VmtEvent, VmtEventIter, VmtFileHeader, VmtView, crc32_events, encode_vmt_into,
    encoded_vmt_len,
};

#[cfg(feature = "alloc")]
pub use crate::vmt::{decode_vmt, encode_vmt};

#[cfg(feature = "std")]
pub use crate::vmt::{VmtFileError, read_vmt_file, write_vmt_file};

#[cfg(feature = "alloc")]
pub use crate::hcd::{
    HCD_SCHEMA_VERSION, HcdContract, HcdInvariant, HcdInvariantKind, HcdRegister,
    HcdRegisterClass, HcdState, HcdTransition, export_hcd_json, export_hcd_smtlib,
    export_hcd_toml,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ieee_crc32_standard_vector() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_ieee(b""), 0x0000_0000);
    }

    #[test]
    fn golden_vmt_bytes_match_python_codec_byte_for_byte() {
        let header = VmtFileHeader::new(TargetArch::AArch64, 0x2_31C0_0000, 0x8020_0000);
        let event = VmtEvent {
            timestamp_ns: 1_234_000,
            phys_addr: 0x2_31C0_0000,
            value: 0x0000_0001,
            pc_hash: 0x1001_CAFE,
            flags: FL_WRITE | FL_WIDTH_4 | FL_BARRIER_POST,
            irq_vec: 0,
        };
        let mut buf = [0u8; 64];
        let written = encode_vmt_into(header, &[event], &mut buf).expect("encode golden");
        assert_eq!(written, 64);

        // Exact 64-byte vector independently produced by tools/vmt-qemu-capture/capture_qemu_trace.py
        const EXPECTED: [u8; 64] = [
            0x56, 0x4d, 0x54, 0x31, 0x01, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0xca, 0x06,
            0xdb, 0x9a, 0x00, 0x00, 0xc0, 0x31, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x80,
            0x00, 0x00, 0x00, 0x00, 0x50, 0xd4, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xc0, 0x31, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xfe, 0xca, 0x01, 0x10, 0x45, 0x00, 0x00, 0x00,
        ];
        assert_eq!(buf, EXPECTED);

        let view = VmtView::parse(&buf).expect("parse golden");
        assert_eq!(view.header().crc32, 0x9ADB_06CA);
        assert_eq!(view.get(0), Some(event));
    }

    #[test]
    fn vmt_zero_copy_round_trip_and_corruption_rejection() {
        let header = VmtFileHeader::new(TargetArch::AArch64, 0x2_31C0_0000, 0x8020_0000);
        let events = [
            VmtEvent {
                timestamp_ns: 1_234_000,
                phys_addr: 0x2_31C0_0000,
                value: 0x0000_0001,
                pc_hash: 0x1001_CAFE,
                flags: FL_WRITE | FL_WIDTH_4 | FL_BARRIER_POST,
                irq_vec: 0,
            },
            VmtEvent {
                timestamp_ns: 1_500_000,
                phys_addr: 0x2_31C0_0008,
                value: 0x0000_0005,
                pc_hash: 0x1004_BEEF,
                flags: FL_WIDTH_4 | FL_IRQ_PENDING,
                irq_vec: 412,
            },
            VmtEvent {
                timestamp_ns: 2_100_000,
                phys_addr: 0x2_31C0_0080,
                value: 0x0000_0001,
                pc_hash: 0x3020_1234,
                flags: FL_WRITE | FL_WIDTH_8 | FL_BARRIER_PRE,
                irq_vec: 0,
            },
        ];

        // Pure stack-buffer zero-alloc encoding
        let mut stack_buf = [0u8; VMT_HEADER_SIZE + 3 * VMT_EVENT_SIZE];
        let written = encode_vmt_into(header, &events, &mut stack_buf).expect("encode_vmt_into");
        assert_eq!(written, 128);
        assert_eq!(&stack_buf[0..4], b"VMT1");

        // Zero-copy view verification
        let view = VmtView::parse(&stack_buf).expect("VmtView::parse");
        assert_eq!(view.len(), 3);
        assert_eq!(view.header().arch(), Ok(TargetArch::AArch64));
        assert_eq!(view.header().mmio_base, 0x2_31C0_0000);
        assert_eq!(view.header().iommu_aperture_base, 0x8020_0000);
        assert_eq!(view.get(0), Some(events[0]));
        assert_eq!(view.get(1), Some(events[1]));
        assert_eq!(view.get(2), Some(events[2]));
        assert_eq!(view.get(0).unwrap().access_width_bytes(), 4);
        assert_eq!(view.get(2).unwrap().access_width_bytes(), 8);

        // Owned round-trip via encode_vmt / decode_vmt
        #[cfg(feature = "alloc")]
        {
            let encoded = encode_vmt(header, &events).expect("encode_vmt");
            assert_eq!(encoded.as_slice(), &stack_buf[..]);
            let (dec_hdr, dec_evs) = decode_vmt(&encoded).expect("decode_vmt");
            assert_eq!(dec_hdr.event_count, 3);
            assert_eq!(dec_evs.as_slice(), &events[..]);

            // Flip 1 bit in payload -> CRC32 mismatch MUST fail
            let mut corrupted = encoded.clone();
            corrupted[VMT_HEADER_SIZE + 7] ^= 0x01;
            assert!(matches!(
                decode_vmt(&corrupted),
                Err(VmtError::CrcMismatch { .. })
            ));

            // Flip 1 byte in magic -> InvalidMagic MUST fail
            let mut bad_magic = encoded.clone();
            bad_magic[0] = b'X';
            assert!(matches!(
                decode_vmt(&bad_magic),
                Err(VmtError::InvalidMagic(_))
            ));

            // Truncated payload -> LengthMismatch MUST fail
            assert!(matches!(
                decode_vmt(&encoded[..encoded.len() - 4]),
                Err(VmtError::LengthMismatch { .. })
            ));
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn hcd_exporters_emit_valid_toml_json_and_balanced_qfabv_smtlib() {
        use alloc::string::ToString;
        use alloc::vec;

        let mut contract = HcdContract {
            schema_version: HCD_SCHEMA_VERSION,
            device_id: "virtio-net-mmio".to_string(),
            compatible: "virtio,mmio".to_string(),
            target_arch: TargetArch::Rv64gc,
            mmio_base: 0x1000_1000,
            mmio_size: 0x1000,
            iommu_aperture_base: 0x8020_0000,
            iommu_aperture_size: 0x0010_0000,
            stage0_monitor_base: 0x8000_0000,
            stage0_monitor_size: 0x0001_0000,
            initial_state: 0,
            state_count: 2,
            states: vec![
                HcdState {
                    id: 0,
                    label: "Reset".to_string(),
                    access_sequence: vec![],
                    is_initial: true,
                    is_fault: false,
                },
                HcdState {
                    id: 1,
                    label: "FaultBarrier".to_string(),
                    access_sequence: vec!["BadUnfencedNotify".to_string()],
                    is_initial: false,
                    is_fault: true,
                },
            ],
            registers: vec![HcdRegister {
                name: "QUEUE_NOTIFY".to_string(),
                phys_addr: 0x1000_1050,
                offset: 0x50,
                width_bytes: 4,
                class: HcdRegisterClass::Doorbell,
                readable: false,
                writable: true,
                requires_pre_barrier: true,
                requires_iommu_lock: true,
                confidence_pct: 99,
            }],
            transitions: vec![
                HcdTransition {
                    from_state: 0,
                    from_label: "Reset".to_string(),
                    input_symbol: "Reset".to_string(),
                    output_symbol: "ResetOk".to_string(),
                    to_state: 0,
                    to_label: "Reset".to_string(),
                    is_fault: false,
                    requires_barrier: false,
                    requires_iommu_lock: false,
                },
                HcdTransition {
                    from_state: 0,
                    from_label: "Reset".to_string(),
                    input_symbol: "BadUnfencedNotify".to_string(),
                    output_symbol: "FaultMissingBarrier".to_string(),
                    to_state: 1,
                    to_label: "FaultBarrier".to_string(),
                    is_fault: true,
                    requires_barrier: true,
                    requires_iommu_lock: false,
                },
            ],
            invariants: vec![HcdInvariant {
                id: "INV_BARRIER".to_string(),
                kind: HcdInvariantKind::BarrierBeforeDoorbell,
                description: "Doorbell write requires prior fence".to_string(),
                smt_assertion: "(=> is_doorbell_write barrier_pre)".to_string(),
            }],
            contract_crc32: 0,
        };
        let crc = contract.recompute_crc32();
        assert_ne!(crc, 0);

        let toml = export_hcd_toml(&contract);
        assert!(toml.contains("[contract]"));
        assert!(toml.contains("device_id = \"virtio-net-mmio\""));
        assert!(toml.contains("[[transitions]]"));
        assert!(toml.contains("BadUnfencedNotify"));

        let json = export_hcd_json(&contract);
        assert!(json.starts_with('{'));
        assert!(json.trim_end().ends_with('}'));
        assert!(json.contains("\"device_id\": \"virtio-net-mmio\""));

        let smt = export_hcd_smtlib(&contract);
        assert!(smt.contains("(set-logic QF_ABV)"));
        assert!(smt.contains("(select iommu_allow dma_ptr)"));
        assert!(smt.contains("learned_fault_step"));
        assert!(smt.contains("(check-sat)"));

        // Verify balanced S-expression parentheses in SMT-LIB2 output
        let mut depth: i32 = 0;
        for line in smt.lines() {
            let code = line.split(';').next().unwrap_or("");
            for ch in code.chars() {
                if ch == '(' {
                    depth += 1;
                } else if ch == ')' {
                    depth -= 1;
                    assert!(depth >= 0, "unbalanced ')' in SMT-LIB2 output");
                }
            }
        }
        assert_eq!(depth, 0, "unclosed '(' in SMT-LIB2 output");
    }
}
