#![no_std]
#![forbid(unsafe_code)]

//! `vm-isa-aarch64` — Clean-room ARMv8-A (`A64`) instruction decoder/encoder,
//! cycle-accurate EL2/EL0 Stage-2 hardware-firewall emulator, zero-heap `#![no_std]`
//! Stage-0 VCG (`VCG -> CNF`), and static machine-code verifier for `.pcbm` bundles.
//!
//! Core decoding, encoding, Stage-2 hardware firewall (`Aarch64Core`), Stage-0 VCG
//! (`emit_aarch64_stage0_vcg_packed_cnf`), and the built-in verified payload kernel
//! compile in `#![no_std]` `#![forbid(unsafe_code)]` with zero heap allocation
//! (including `aarch64-unknown-none`). The host `Vec`-backed emulator wrapper and full
//! path-sensitive CFG/abstract-interval verifier are enabled by the default `std` feature.

pub mod decode;
pub mod exec;
pub mod kernel;
pub mod stage0_vcg;
pub mod verify;
