#![no_std]
#![forbid(unsafe_code)]

//! `vm-isa-x86_64` — Clean-room x86-64 (`Ring-0` / Intel `VMX` `EPT` + `VT-d` IOMMU)
//! instruction decoder/encoder, deterministic zero-heap 4KB `EPT` + `VT-d` hardware-firewall
//! emulator with branchless constant-time trace logging, `#![no_std]` Stage-0 VCG (`VCG -> CNF`),
//! and static constant-time / `LFENCE` / `EPT` W^X / `VT-d` machine-code verifier for `.pcbm` v1.
//!
//! Core decoding, encoding, 4KB `EPT` + `VT-d` hardware firewall (`X86_64Core`), Stage-0 VCG
//! (`emit_x86_64_stage0_vcg_packed_cnf`), and the built-in verified constant-time DMA/VMX payload
//! kernel compile in `#![no_std]` `#![forbid(unsafe_code)]` with zero heap allocation. The host
//! `Vec`-backed emulator wrapper and full path-sensitive CFG/taint/interval verifier are enabled
//! by the default `std` feature.

pub mod decode;
pub mod exec;
pub mod kernel;
pub mod stage0_vcg;
pub mod verify;
